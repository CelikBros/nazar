//! Finds the files that a command line starts. Nothing is started and no shell is asked: names are
//! split and looked up as Windows does it, and what cannot be told for certain is a named gap.
//! Bir komut satırının başlattığı dosyaları bulur. Hiçbir şey başlatılmaz, kabuğa sorulmaz.
//!
//! A program that runs scripts for others, such as `wscript`, is followed to its script as far as
//! that is plainly named. Other interpreters are not known here; only they themselves are found.

use super::Surroundings;
use nazar_protocol::CoverageIssueCode;
use std::path::{Component, Path, PathBuf};

/// The longest command line that Windows takes.
const MAX_CHARACTERS: usize = 32_767;
/// How many beginnings of a line without quotes are tried as the name of the program.
const MAX_BEGINNINGS: usize = 128;
/// `cmd /c powershell -File x` is followed, an endless chain is not.
const MAX_DEPTH: u32 = 4;
/// What Windows tries to add to the name of a program.
const PROGRAM: &[&str] = &["", ".exe", ".com", ".bat", ".cmd"];
const LIBRARY: &[&str] = &["", ".dll"];
const SCRIPT: &[&str] = &[""];
/// What else the shell of Windows would try. Nothing of it is searched for, but where one of these
/// lies an entry may start something.
const ALSO_STARTED: &[&str] = &[".pif", ".lnk"];

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Found {
    pub(super) files: Vec<PathBuf>,
    pub(super) gaps: Vec<CoverageIssueCode>,
}

impl Found {
    fn files(&mut self, files: Vec<PathBuf>) {
        for file in files {
            if !self.files.contains(&file) {
                self.files.push(file);
            }
        }
    }

    pub(super) fn gap(&mut self, code: CoverageIssueCode) {
        if !self.gaps.contains(&code) {
            self.gaps.push(code);
        }
    }

    fn unclear(&mut self) {
        self.gap(CoverageIssueCode::StartupEntryUnclear);
    }
}

pub(super) struct Finder<'a> {
    pub(super) system: &'a dyn Surroundings,
    /// What there is under a path. It is asked only for paths on this computer and must not open the
    /// file.
    pub(super) look: &'a dyn Fn(&Path) -> There,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum There {
    File,
    Folder,
    /// The system says that nothing has this name.
    Nothing,
    /// It could not be looked at, or the system would look elsewhere under this name.
    Unknown,
}

/// What a name led to.
enum Lookup {
    Files(Vec<PathBuf>),
    /// On the network; not looked at.
    Remote,
    Missing,
}

impl Finder<'_> {
    /// `for_32_bit`: the line stands where 32-bit programs write theirs. To these the system shows
    /// another folder in place of `System32`, so a file is looked for in both.
    pub(super) fn follow(&self, line: &str, for_32_bit: bool, found: &mut Found) {
        self.follow_line(line, for_32_bit, 0, found);
    }

    /// As [`Self::follow`] for a program whose path is known apart from its arguments.
    pub(super) fn follow_target(&self, target: &str, arguments: &str, found: &mut Found) {
        if target.contains('"') {
            return found.unclear();
        }
        self.follow(&format!("\"{target}\" {arguments}"), false, found);
    }

    /// Whether an entry with this line certainly starts nothing: it is empty, or it names a program
    /// by its whole path on a drive of this computer, and no reading of the line leads to anything.
    /// Every doubt is a no, because the entry is then no gap of the examination.
    pub(super) fn starts_nothing(&self, line: &str, for_32_bit: bool) -> bool {
        if line.chars().all(|sign| sign == '"' || sign.is_whitespace()) {
            return true;
        }
        let expanded = (line.len() <= MAX_CHARACTERS)
            .then(|| self.expand(line))
            .flatten();
        let Some(expanded) = expanded else {
            return false;
        };
        let line = expanded.trim();
        let mut readings = beginnings(line);
        // One more would be needed to have tried them all.
        readings.len() < MAX_BEGINNINGS
            && readings.all(|(name, rest)| {
                // `C:\Program Files\A` is only the beginning of `C:\Program Files\A B\app.exe`.
                let goes_on = !line.starts_with('"') && rest.contains(['\\', '/']);
                self.is_nothing(name, goes_on, for_32_bit)
            })
    }

    fn is_nothing(&self, name: &str, goes_on: bool, for_32_bit: bool) -> bool {
        let name = name.trim().replace('/', "\\");
        let path = Path::new(&name);
        // A drive that is not there now can be back at the next start.
        let is_here = !name.starts_with(r"\\")
            && path.is_absolute()
            && !self.system.is_elsewhere(path)
            && path
                .ancestors()
                .last()
                .is_some_and(|drive| (self.look)(drive) == There::Folder);
        if !is_here {
            return false;
        }
        let mut places = self.places(path, for_32_bit);
        if for_32_bit {
            // To 32-bit programs the variable for the first one names the second one.
            let folder = |name| self.system.variable(name).map(PathBuf::from);
            let native = folder("ProgramFiles").and_then(|folder| strip_folder(path, &folder));
            places.extend(native.and_then(|below| Some(folder("ProgramFiles(x86)")?.join(below))));
        }
        places.iter().all(|place| {
            PROGRAM.iter().chain(ALSO_STARTED).all(|ending| {
                match (self.look)(&with_ending(place, ending)) {
                    There::Nothing => true,
                    There::Folder => goes_on || !ending.is_empty(),
                    There::File | There::Unknown => false,
                }
            })
        })
    }

    fn follow_line(&self, line: &str, for_32_bit: bool, depth: u32, found: &mut Found) {
        let expanded = (line.len() <= MAX_CHARACTERS && depth < MAX_DEPTH)
            .then(|| self.expand(line))
            .flatten();
        let Some(line) = expanded else {
            return found.unclear();
        };
        let Some((files, rest)) = self.first(&line, PROGRAM, for_32_bit, found) else {
            return;
        };
        let host = files[0]
            .file_stem()
            .map(|name| name.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let for_32_bit = for_32_bit
            || self
                .windows("SysWOW64")
                .is_some_and(|folder| is_below(&files[0], &folder));
        found.files(files);
        match host.as_str() {
            "rundll32" => self.library(rest, for_32_bit, found),
            "regsvr32" => self.registered(rest, for_32_bit, found),
            "wscript" | "cscript" => {
                self.script(after_switches(rest), for_32_bit, found);
            }
            "mshta" => self.script(rest, for_32_bit, found),
            "powershell" => self.power_shell(rest, false, for_32_bit, found),
            "pwsh" => self.power_shell(rest, true, for_32_bit, found),
            "cmd" => self.command_prompt(rest, for_32_bit, depth, found),
            _ => {}
        }
    }

    /// Replaces variables such as `%APPDATA%`. `None` when one is not known.
    fn expand(&self, line: &str) -> Option<String> {
        let mut expanded = String::new();
        let mut rest = line;
        while let Some((before, after)) = rest.split_once('%') {
            expanded.push_str(before);
            let Some((name, after)) = after.split_once('%') else {
                expanded.push('%');
                rest = after;
                break;
            };
            expanded.push_str(&self.system.variable(name)?);
            rest = after;
        }
        expanded.push_str(rest);
        Some(expanded)
    }

    /// The first name of `line` with its files, and what comes after it. Without quotes a path with
    /// spaces is ambiguous; Windows tries one beginning after the other, and so does this.
    fn first<'l>(
        &self,
        line: &'l str,
        endings: &[&str],
        for_32_bit: bool,
        found: &mut Found,
    ) -> Option<(Vec<PathBuf>, &'l str)> {
        let line = line.trim();
        if line.is_empty() || has_scheme(line) {
            found.unclear();
            return None;
        }
        for (name, rest) in beginnings(line) {
            match self.look_up(name, endings, for_32_bit) {
                Lookup::Files(files) => return Some((files, rest)),
                Lookup::Remote => {
                    found.gap(CoverageIssueCode::NetworkPlace);
                    return None;
                }
                Lookup::Missing => {}
            }
        }
        found.gap(CoverageIssueCode::StartupEntryWithoutFile);
        None
    }

    fn look_up(&self, name: &str, endings: &[&str], for_32_bit: bool) -> Lookup {
        let name = name.trim().replace('/', "\\");
        let path = Path::new(&name);
        if name.starts_with(r"\\.\") {
            return Lookup::Missing;
        }
        if name.starts_with(r"\\") && !name.starts_with(r"\\?\") {
            return Lookup::Remote;
        }
        if path.is_absolute() {
            if self.system.is_elsewhere(path) {
                return Lookup::Remote;
            }
            return self.at(path, endings, for_32_bit);
        }
        // Only a name, or a path below the folders in which Windows looks for programs. `C:name`
        // and `\name` depend on where the starting program is, which nobody knows.
        let is_plain = |component| matches!(component, Component::Normal(_));
        if name.is_empty() || !path.components().all(is_plain) {
            return Lookup::Missing;
        }
        for folder in self.system.search_folders() {
            if folder.is_absolute() && !self.system.is_elsewhere(&folder) {
                let there = self.at(&folder.join(path), endings, for_32_bit);
                if let Lookup::Files(_) = there {
                    return there;
                }
            }
        }
        Lookup::Missing
    }

    fn at(&self, path: &Path, endings: &[&str], for_32_bit: bool) -> Lookup {
        let files: Vec<PathBuf> = self
            .places(path, for_32_bit)
            .iter()
            .filter_map(|place| {
                endings
                    .iter()
                    .map(|ending| with_ending(place, ending))
                    .find(|candidate| (self.look)(candidate) == There::File)
            })
            .collect();
        if files.is_empty() {
            Lookup::Missing
        } else {
            Lookup::Files(files)
        }
    }

    /// Where a path really leads.
    fn places(&self, path: &Path, for_32_bit: bool) -> Vec<PathBuf> {
        let system = self.windows("System32");
        let moved = |from: Option<&PathBuf>, to: Option<PathBuf>| {
            let below = strip_folder(path, from?)?;
            Some(to?.join(below))
        };
        // This name of `System32` exists for 32-bit programs only.
        let native = moved(self.windows("Sysnative").as_ref(), system.clone());
        let mut places = vec![native.unwrap_or_else(|| path.to_path_buf())];
        if for_32_bit {
            places.extend(moved(system.as_ref(), self.windows("SysWOW64")));
        }
        places
    }

    fn windows(&self, folder: &str) -> Option<PathBuf> {
        Some(self.system.windows_folder()?.join(folder))
    }

    fn script(&self, line: &str, for_32_bit: bool, found: &mut Found) {
        if let Some((files, _)) = self.first(line, SCRIPT, for_32_bit, found) {
            found.files(files);
        }
    }

    /// `rundll32 file.dll,Function`, where the path may have spaces without quotes.
    fn library(&self, rest: &str, for_32_bit: bool, found: &mut Found) {
        let rest = rest.trim();
        let name = match rest.strip_prefix('"') {
            Some(_) => rest,
            None => rest.split(',').next().unwrap_or(rest),
        };
        if let Some((files, _)) = self.first(name, LIBRARY, for_32_bit, found) {
            found.files(files);
        }
    }

    /// `regsvr32 /s /i:something file.dll`; what follows `/i:` can be a script from anywhere.
    fn registered(&self, rest: &str, for_32_bit: bool, found: &mut Found) {
        let library = after_switches(rest);
        if rest[..rest.len() - library.len()].contains(':') {
            found.unclear();
        }
        self.library(library, for_32_bit, found);
    }

    fn power_shell(&self, rest: &str, file_first: bool, for_32_bit: bool, found: &mut Found) {
        /// Switches with a value of their own. A name may be cut short as long as it is unique.
        const WITH_VALUE: &[&str] = &[
            "executionpolicy",
            "ep",
            "windowstyle",
            "workingdirectory",
            "wd",
            "version",
            "inputformat",
            "if",
            "outputformat",
            "of",
            "configurationname",
            "configurationfile",
            "custompipename",
            "psconsolefile",
            "settingsfile",
        ];
        let mut words = words(rest).into_iter();
        while let Some(word) = words.next() {
            let Some(switch) = word.strip_prefix(['-', '/', '\u{2013}', '\u{2014}']) else {
                // `powershell` takes this as a command, which can be anything but a plain script.
                if file_first || word.to_lowercase().ends_with(".ps1") {
                    self.script(&format!("\"{word}\""), for_32_bit, found);
                } else {
                    found.unclear();
                }
                return;
            };
            let switch = switch.to_lowercase();
            let is = |name: &str| !switch.is_empty() && name.starts_with(&switch);
            if is("file") {
                return match words.next() {
                    Some(name) => self.script(&format!("\"{name}\""), for_32_bit, found),
                    None => found.unclear(),
                };
            }
            if is("command") || is("commandwithargs") || is("encodedcommand") || switch == "ec" {
                return found.unclear();
            }
            if WITH_VALUE.iter().any(|name| is(name)) {
                words.next();
            }
        }
    }

    /// `cmd /q /c line`. Only one plain command is followed.
    fn command_prompt(&self, rest: &str, for_32_bit: bool, depth: u32, found: &mut Found) {
        let mut rest = rest.trim_start();
        let line = loop {
            let Some(switch) = rest.strip_prefix('/') else {
                // Nothing that it would run, or something that is not understood.
                if !rest.is_empty() {
                    found.unclear();
                }
                return;
            };
            let letter = switch.chars().next().unwrap_or(' ');
            let after = &switch[letter.len_utf8().min(switch.len())..];
            if matches!(letter.to_ascii_lowercase(), 'c' | 'k' | 'r') {
                break after.trim();
            }
            let end = after
                .find(|sign: char| sign.is_whitespace() || sign == '/')
                .unwrap_or(after.len());
            rest = after[end..].trim_start();
        };
        // `cmd` takes away the first and the last quote.
        let line = line
            .strip_prefix('"')
            .and_then(|line| line.strip_suffix('"'))
            .unwrap_or(line)
            .trim()
            .trim_start_matches('@');
        if line.contains(['&', '|', '<', '>', '^', '\n', '\r']) {
            return found.unclear();
        }
        let line = without_word(line, "call").unwrap_or(line);
        let line = match without_word(line, "start") {
            Some(started) => after_start(started),
            None => line,
        };
        self.follow_line(line, for_32_bit, depth + 1, found);
    }
}

fn with_ending(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

/// What can be the name of the program in a trimmed line, each with what comes after it. A name in
/// quotes ends with them; without quotes every space can be the end.
fn beginnings(line: &str) -> std::vec::IntoIter<(&str, &str)> {
    let beginnings: Vec<_> = match line.strip_prefix('"') {
        Some(quoted) => vec![quoted.split_once('"').unwrap_or((quoted, ""))],
        None => line
            .char_indices()
            .filter(|(_, sign)| sign.is_whitespace())
            .map(|(end, _)| end)
            .chain([line.len()])
            .take(MAX_BEGINNINGS)
            .map(|end| line.split_at(end))
            .take_while(|(name, _)| !name.contains('"'))
            .collect(),
    };
    beginnings.into_iter()
}

/// `javascript:`, `https:` or `shell:`, but not the letter of a drive.
fn has_scheme(line: &str) -> bool {
    line.trim_start_matches('"')
        .split_once(':')
        .is_some_and(|(scheme, _)| {
            scheme.len() > 1
                && scheme
                    .chars()
                    .all(|sign| sign.is_ascii_alphanumeric() || "+-.".contains(sign))
        })
}

fn is_below(path: &Path, folder: &Path) -> bool {
    strip_folder(path, folder).is_some()
}

/// Windows does not tell upper and lower case apart in these names.
fn strip_folder(path: &Path, folder: &Path) -> Option<PathBuf> {
    let mut rest = path.components();
    for part in folder.components() {
        if !rest.next()?.as_os_str().eq_ignore_ascii_case(part) {
            return None;
        }
    }
    let rest = rest.as_path();
    (!rest.as_os_str().is_empty()).then(|| rest.to_path_buf())
}

fn after_switches(line: &str) -> &str {
    let mut rest = line.trim_start();
    while rest.starts_with(['/', '-']) {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        rest = rest[end..].trim_start();
    }
    rest
}

fn without_word<'l>(line: &'l str, word: &str) -> Option<&'l str> {
    let (first, rest) = line.split_at_checked(word.len())?;
    (first.eq_ignore_ascii_case(word) && rest.starts_with(char::is_whitespace))
        .then(|| rest.trim_start())
}

/// `start "title" /min /d folder program`: the first text in quotes is always the title.
fn after_start(line: &str) -> &str {
    let after_quotes = |line: &str| -> Option<usize> {
        let end = line.strip_prefix('"')?.find('"')?;
        Some(end + 2)
    };
    let mut rest = line;
    if let Some(end) = after_quotes(rest) {
        rest = rest[end..].trim_start();
    }
    while rest.starts_with('/') {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let has_value = ["/d", "/node", "/affinity", "/machine"]
            .iter()
            .any(|switch| rest[..end].eq_ignore_ascii_case(switch));
        rest = rest[end..].trim_start();
        if has_value {
            let end = after_quotes(rest)
                .or_else(|| rest.find(char::is_whitespace))
                .unwrap_or(rest.len());
            rest = rest[end..].trim_start();
        }
    }
    rest
}

/// Divided at spaces that are not in quotes; the quotes are taken away.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    for sign in line.chars() {
        match sign {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            sign if sign.is_whitespace() && !quoted => words.extend(word.take()),
            sign => word.get_or_insert_default().push(sign),
        }
    }
    words.extend(word);
    words
}
