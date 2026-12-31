# Scan engine integration

[Türkçe](engine-integration.tr.md)

This document describes how an external scan engine is attached to the Nazar Agent. The
first engine is ClamAV 1.5.5. The work belongs to stages 2 and 3 of the
[roadmap](roadmap.en.md) and is in progress: it exists for development and in a [trial installer](#trial-installer-for-windows)
for a few named people, is not released, and is not protection. The message format is defined in the [IPC document](ipc-protocol.en.md) and
the threats in the [threat model](threat-model.en.md); neither is repeated here.

## Purpose and first principle

An incomplete scan is never shown as a complete one. A report therefore keeps three things
apart, and none of them hides another:

- **Coverage:** what could be examined.
- **Finding:** what was observed.
- **Action:** what was done. Today this is always "nothing": the only policy is
  `report_only`.

The most important lesson of the stage 1 experiment is behind this design: an engine's "OK"
does not mean "I examined all of it".

## What runs where

| Part | Where | Task |
|---|---|---|
| File walker and exact-hash engine | `nazar-core`, inside the Agent | Decides which files are in scope, applies the limits, computes SHA-256, and compares it with the signed `.etdb` database |
| Coverage inspector | `nazar-coverage`, inside the Agent | Recognises containers and checks the structure of ZIP archives |
| Engine boundary and ClamAV adapter | `nazar-engine`, inside the Agent | Checks the engine, starts it, and reads its output |
| ClamAV (`clamscan`) | Separate, confined process | Examines the content of the listed files |
| Orchestration and report | `nazar-agent` | Combines all observations and computes the overall coverage |

The engine receives an explicit list of files, never a directory. Code outside the adapter
knows only the `ScanEngine` trait, so that an engine can be replaced.

The scanner process ends with its work; a short start before it only asks for the version. A small
scan needs one process, a large one is examined [in parts](#parts-and-limits-of-a-scan) with one
process each. No daemon is used. On Windows the ClamAV daemon offers only a loopback
TCP socket without authentication; in stage 1 another process was able to have it scan a path
and to shut it down. The price is that every process loads the signatures again.

The Agent records size, modification time, change time, and file identity while it hashes a file
and compares them after the engine has finished. The change time also shows a file whose size and
modification time were restored. A file that differs is `notExamined` with `changed_during_scan`;
a finding about it is kept.

On Windows an ordinary path to a name such as `a.zip.` leads to its neighbour `a.zip`, because the
system removes dots and spaces at the end and turns some names, such as `NUL`, into devices. An
entry with such a name is not opened and such a folder is not entered; both are listed with
`unsupported_path`. As the chosen target such a path is refused as `invalid_path`.

A subfolder that cannot be listed is a gap (`entry_unavailable`) and the scan goes on. Only when the
chosen folder itself cannot be listed does the scan end without a report.

## Files that lie only in the cloud

A synchronised folder such as OneDrive shows files whose content is not on the computer. Opening one
makes the system download it. Nazar does not open them. Windows marks such files in the folder listing;
Nazar reads that mark there, before any file is opened, and asks for it again

- before a file is read and before its structure is checked,
- right before a part is handed to the engine,
- after the engine has finished with the part.

These files are counted on their own, in the note `cloud_only_files`. They are not in `filesSeen`, do not
use up the file limit, and are never listed one by one. A folder with such a mark is not entered and is
counted in `cloud_only_folders`. With either of them the overall level is `unverified` at best. A single
chosen file that lies only in the cloud is not fetched either; the report then says that nothing was examined.

- **What remains possible.** The cloud program can take a file away after the last look and before the
  engine opens it. Then the system downloads that file. The gap can last as long as one part.
- **The mark.** It is the attribute that asks for a download when the content is read, the one for
  opening, or "offline". It was seen on the files of one OneDrive folder. Other cloud programs were not tried.
- **Drives of a cloud program or in the network.** Their files need not carry the mark. Before a scan of a
  network drive, or of a drive letter behind which there is no ordinary disk, the desktop says that files may be
  downloaded and asks whether to go on. A cloud program that looks like an ordinary disk is not recognised,
  and an encrypted container is asked about without need. This question exists on Windows only.

## Parts and limits of a scan

The engine proves its work only by ending properly, so a run that is stopped proves nothing. A large
scan is therefore divided into parts of about 75 seconds of estimated work. Whatever is estimated at up to
90 seconds is one part, because each start loads the signatures again. The estimate uses the size and the
number of the files; its numbers come from single measurements on one computer and stand together in
`nazar-agent` (`batches.rs`).

- **Time limit.** The Agent stops the work before the limit of the scan, 20 seconds before one of 15 minutes, and
  writes the report. The files of the part that was stopped and all files not begun are `notExamined`; what was
  examined before stays examined. A part that cannot end in time is not begun, except the first one.
- **List of files.** It may take a third of the time and holds at most 100,000 files and 64 MiB. A longer
  list is cut, and what is in it is examined. The report then does not know how many files there are in all
  (`fileListComplete`).
- **Findings** are kept whatever happens to the engine or to the time.
- **Failures.** After a run that did not end properly the scan goes on with the next part. After two such
  runs, or at once if the engine or its signatures cannot be used, the engine is given up for this scan: the
  other files are only compared by hash and are `notExamined`.
- **One set of signatures.** All parts of a scan use the same signatures; with the signature store the scan
  holds them until its end. If they differ all the same, which is possible only with a folder of the developer,
  the engine is given up and the report says so (`signatures_changed`).

## The quick scan

Only on Windows. It looks where harmful programs usually arrive or start, without a choice of the person, and
lasts at most ten minutes. Its places, in this order (`nazar-agent`, `quick`; the numbers are in `batches.rs`):

| Place | Share of the time | What belongs to it |
|---|---|---|
| Downloads | 35 % | The folder with its subfolders |
| Startup | 15 % | The two startup folders and the `Run` and `RunOnce` keys of the user and of the computer, 32-bit ones included |
| Desktop | 15 % | The folder with its subfolders |
| Temporary files | 10 % | The person's own folder, without the one that Nazar and the engine use during the scan |
| Running programs | 25 % | The files of the programs, as far as Windows shows them |

- **Time.** The parts of a place are planned with its share, and time that it leaves over goes to the later ones. A
  part that was begun may go on after the share: for 30 seconds, or for as long as it was estimated if that is more,
  but never beyond the end of the work, because a run that is stopped proves nothing. The later places share what is
  left then. The first part is small, a quarter of the first share, and shows how fast the computer is. What a place
  does not finish is `notExamined` and counted there as not reached. Collecting the files is divided by the same shares.
- **Order.** In the folders the newest files come first, in the other two places the smallest. A file that belongs
  to two places counts in the first; if it also starts or runs, it is examined there before the others, whatever its
  kind and size.
- **Kind.** In the folders only files that can carry or start a program are examined: programs, installers, scripts,
  shortcuts, archives, disk images, Office files, PDF, and web pages. The name decides, and behind any other
  name the first bytes, so a program called `photo.jpg` is not passed over. The rest is counted (`other_kind`).
- **Size.** In the folders a file above 100 MB is left out and counted (`too_large`). It is `notExamined`.
- **Entries of the startup.** The command is only read, never run and never given to a shell. Variables are filled in,
  shortcuts are read, and behind `rundll32`, `regsvr32`, `wscript`, `cscript`, `mshta`, `powershell`, `pwsh`, and `cmd`
  the file that they start is looked for as well. What leads to no file or is not understood is reported with the name
  of the entry.
- **Entries that start nothing.** An entry of the registry that is empty, or that names a program by its whole path on
  a drive of this computer where no such file exists, starts nothing, so nothing was missed. It is counted
  (`withoutEffect`) and named, and does not make the scan incomplete. Every doubt keeps it a gap: a name without its
  folder, an unknown variable, a drive that is not there, a folder that cannot be read, a shortcut (Windows may search
  for its file elsewhere), and a file that only an argument names. The command line itself is never in the report, because it can hold a password.
- **Cloud and network.** Files that lie only in the cloud are left alone, as everywhere. A place or program on a
  network or cloud drive is not opened; it is reported (`network_place`).
- **Result.** At best `unverified`, never `no_known_gap`. Files not reached, too large, or unreadable and
  startup entries that were not resolved make it `incomplete`. Files of other kinds and programs whose
  file Windows does not show do not, but both are stated.

It does not look at services, scheduled tasks, memory, loaded libraries, or browser extensions. It does not follow
what Python, Java, or `msiexec` start, nor what stands inside a batch file; there the program or the batch file itself is examined.

Sticks and memory cards: the desktop lists drives that Windows calls removable and that hold a medium it can read. A
stick locked with BitLocker is not in the list. External hard disks count as fixed for Windows; "Choose a folder" is
the way to scan them. A stick that is pulled out during the scan gives an incomplete report.
- **Cancelling** ends the scan without a report, as before.

## When an engine run is complete

A run is complete only if all of this holds:

1. The program files match the pinned manifest and the program answers with the pinned version.
2. Nazar did not stop the process, and it ended by itself with exit code 0 or 1.
3. The end summary is present and names the pinned version.
4. Every output line belongs to a listed file or to the summary.
5. The exit code agrees with the results: 1 exactly when something was reported.
6. Every listed file has a result.
7. The summary says that at least one signature was loaded. An engine without signatures answers
   "OK" for everything.
8. The engine and signature directories hold the same unchanged files before and after the run.
   Otherwise it is not known which signatures were used, and the report names none.

When a run is not complete, its findings are kept and nothing else: every file that was handed to it is
`notExamined`, also one for which the engine had already answered "OK".

Exit code 2 has one exception. ClamAV also uses it when only single files could not be
processed, for example because they were locked, had vanished, or were above the size limit.
If the run ended properly, every file has a result, and the complaint can be traced to a
named file, the engine status is `ran`, and only those files carry the gap: `notExamined` for
a locked or vanished file, `partiallyExamined` for one above an engine limit.

## Nazar's own coverage check

ClamAV runs with its notices for encrypted content and exceeded limits switched on. Nazar
reads these notices as gaps, never as findings. They are not enough: ClamAV 1.5.5 was observed
to skip ZIP64 entries, LZMA-compressed ZIP entries, and truncated ZIP files silently and to
answer "OK". The coverage inspector therefore looks at every file itself.

**What it reads.** The first and last bytes of the file and, for the ZIP family (zip, docx,
xlsx, jar, apk, and so on), the end records, the central directory, and the fixed part of each
local header. The file name plays no role. It decompresses nothing, reads with fixed budgets,
and contains no `unsafe` code.

**What it reports.**

| Observation | Code | Class |
|---|---|---|
| Encrypted entries or an encrypted directory | `encrypted_content` | `partiallyExamined` |
| ZIP64 entries or a ZIP64 end record | `zip64_entry` | `partiallyExamined` |
| Compression other than stored, Deflate, Deflate64, or bzip2 | `unsupported_compression` | `partiallyExamined` |
| Missing, truncated, or unreadable directory | `damaged_archive` | `partiallyExamined` |
| Header fields that contradict each other, overlapping entries, data before, between, or after the entries that belongs to none of them | `inconsistent_archive` | `partiallyExamined` |
| Declared sizes or counts above the engine limits | `limit_exceeded` | `partiallyExamined` |
| RAR archive | `unsupported_container` | `partiallyExamined` |
| NTFS data streams beside the main one, except `Zone.Identifier` | `additional_streams` | `partiallyExamined` |
| A ZIP, RAR, 7z, or CAB archive inside a file of another kind, such as a self-extracting program | `embedded_archive` | `coverageUnverified` |
| The inspection itself could not be finished | `inspection_failed` | `coverageUnverified` |
| Another recognised container: 7z, gzip, bzip2, xz, zstd, tar, CAB, ISO, OLE2, PDF | counted, not listed | `coverageUnverified` |

Between ZIP entries, data descriptors, zero bytes, and the signature block of Android packages are
not taken for hidden data. An archive inside another file is searched for in the first 100 MiB,
which is also the size limit of the engine, and counts only if the fields behind its magic bytes
make sense. The streams of files and folders are listed by the file walker; the streams of a folder
make the scan `incomplete` without changing a file's class.

**What it cannot see.**

- **Damaged content.** A ZIP whose structure is sound but whose compressed data is damaged is
  noticed neither by the engine nor by Nazar.
- **Nested archives.** Only the outermost level is inspected. An archive inside a ZIP is left
  to the engine, and a gap inside it may stay unnoticed.
- **Unknown formats.** A container that is not in the table above is treated as an ordinary
  file and can be counted as `examined`. The same holds for an archive inside another file if its
  header was altered or it is of a kind that is not searched for.
- **Places inside an archive that belong to it.** Comments, extra fields, the space of a data
  descriptor, and the signature block of an Android package can carry data that is not reported.
- **The `Zone.Identifier` stream.** Its content is neither examined nor reported.
- **False declarations.** Sizes are taken from the archive's own headers, which can lie.

## Coverage classes and overall levels

Every file starts in the best class, and each observation can only lower it.

| `coverageCounts` field | Meaning |
|---|---|
| `examined` | The content engine processed the file and no gap was noticed |
| `structureVerified` | ZIP archive: the structure was checked and hides nothing from the engine. The content was not verified |
| `coverageUnverified` | It is not known whether everything was examined, or no content engine was ready |
| `partiallyExamined` | A part is known to have been left out |
| `notExamined` | The file could not be read, changed, or has no engine result |

The Agent alone computes `overallCoverage`; a client must not show it as better than it is.

| `overallCoverage` | Meaning |
|---|---|
| `no_known_gap` | The content engine ran, and nobody noticed a gap. It does not mean that the files are safe |
| `unverified` | No gap is known, but at least one file is `coverageUnverified`, files lie only in the cloud, or no content engine is configured |
| `incomplete` | At least one file is partially or not examined, the time or file limit was reached, something was skipped, the report was cut short, or a configured engine did not complete its work |

When no content engine is configured, or the configured one cannot be used, only hashes are
compared. That is no examination of the content: no file is then better than `coverageUnverified`,
not even an archive with a sound structure. The overall level is `unverified` at best without a
configured engine, and `incomplete` when the configured one cannot be used.

## Trust in the engine files

- The ClamAV programs for Windows carry no code signature. The SHA-256 of the scanner, its
  libraries, and its certificate is therefore pinned in `nazar-engine`. The files are checked after the Agent starts and
  again before every scan; a different file, an additional library, or an additional
  certificate makes the engine unusable. On Windows the checked files and the signature files stay
  open during the run so that they cannot be replaced. On every platform both directories are
  compared before and after the run.
- ClamAV itself verifies its official signature databases when it loads them. Other signature
  files in the directory are not verified by anyone; the report names them by SHA-256.
- The UnRAR library has a restricted licence and is not used. ClamAV answered "OK" for files
  with RAR magic bytes both with and without this library. Only the magic bytes were tested,
  not a real RAR archive. Nazar recognises RAR itself and reports that its content cannot be
  examined.
- The repository contains neither an engine program nor a ClamAV signature database.

## Confinement of the engine process

| | Windows | Linux and macOS |
|---|---|---|
| Environment, working directory, temporary directory | Clean environment; private directory per run, removed afterwards, or at the next start of the Agent if it was killed | Same |
| Rights | Low integrity level: can read the user's files but not change them; only its scratch directory is opened for writing | Same rights as the Agent |
| Processes | Job object with a single process, ended together with the Agent | Own process group, ended by the Agent when it stops the scan or ends itself. If the Agent is killed: on Linux ended by a parent-death signal, on macOS not |
| Memory | At most 3 GiB | No limit |

Named limits: the engine runs under the user's own account on every platform, and the
operating system does not cut it off from the network. Whether a scan opens a connection has
not been measured; this is planned for stage 5.

There is a pinned manifest only for Windows x64. On Linux and macOS a configured ClamAV engine
is therefore reported as `unavailable`; today it can be used only on Windows.

## Signature updates

`nazar-engine` contains the part that fetches official signatures and keeps them. The Agent runs it,
and the desktop decides when and shows it.

First principle: a damaged or half-downloaded update never breaks the working installation, and
nothing is called current, checked, or updated without proof.

**Where the data comes from.** Only the official program `freshclam` 1.5.5 downloads, once per
update, from `database.clamav.net`. It asks the system's DNS for the newest versions, uses HTTPS, and
sends its version, operating system, architecture, a random identifier that stays the same, and the
date of the signatures present (`If-Modified-Since`). Nazar adds nothing.

**The store.** Every set of signatures is a *generation* in a directory of its own, with a record of
names, sizes, and SHA-256. A small file, `active`, names the one that is used. One earlier generation
is kept. A scan holds its generation by a lock: it is neither changed nor removed meanwhile.

**Steps of an update**

1. Take the store's lock; only one update runs, also with two Agents. Remove what killed runs left:
   only directories with Nazar's own mark, without following links.
2. Respect a wait time: the one the server gave, or Nazar's own of 4 hours after a refusal without
   such a time or a missing patch. Then nothing is started. "The clock" below says what a wrong clock
   does to it.
3. Check the updater's 15 pinned files and 1 GiB of free disk space.
4. Copy the active generation to a staging directory and compare it with its record on the way.
5. Run the updater on the copy. Its state file with the identifier and the wait time is kept outside
   after every run, also after a failed one.
6. Decide the outcome from the versions in the file headers before and after, together with known
   output lines. Exit code 0 alone is "unknown", because `freshclam` also returns it for a missing
   patch, a refusal, or a damaged file.
7. Verify: exactly one form of each of the three databases, a detached signature beside each `.cvd`,
   nothing else, no version lower than in the active generation or than was ever active, no content
   that was refused before. Then the real scanner loads the set and examines two harmless samples, one
   of which it must find by a rule of ours that exists only for this run. The conditions for a
   complete run apply.
8. Write the record, move the directory into its place, and replace `active` in one step.

A process that ends at any point leaves `active` naming a verified generation. If `active` is
missing or damaged, or its generation was altered, the newest other one that verifies is used, and the
store says so.

**Outcomes.** Updated; already current; waiting until a time; or a failure: offline or name not
resolved, connection failed, refused by the server, unexpected answer, patch missing, damaged or
unverifiable data, lower version, content refused before, not enough space, cancelled, timed out,
updater files missing or altered, scanner could not verify, another update running, store failed,
unknown. None of them contains the identifier, an address, or a path. "Last check" is set only when it
is proved that the server offered nothing newer, and belongs to the signatures in use: after a way back
there is none until the next proof.

**Way back.** If the scanner cannot load the active generation, the Agent has the store go back in
the background. Only the scanner's own message that it could not load a signature file, or signatures
that turn out to be empty, lead to this; a crash, a timeout, or a lack of memory does not, neither in a
scan nor while the store verifies a generation. The messages are `Can't verify database integrity`,
`Broken or not a CVD file`, and `Malformed database`, as a whole line and with exit code 2. The store
verifies the previous generation with the scanner, switches to it, and never activates the
content of the failed one again. If no other works, the failed one is tried once more; if it fails
again, the store is empty and the next update starts from nothing.

**Scan and update.** Scans come first:

- A scan holds its generation from start to end. An update never changes it, and the next scan uses the
  new one without a restart of the Agent.
- The verification needs about 1 GB of memory. It waits for the scans that were running when it became
  ready, not for later ones; otherwise scans that overlap could hold it off for ever.
- A scan that starts during the verification does not wait. Both run side by side, like two scans.
- Health, cancel, and scan requests never wait for an update. If the desktop closes the Agent or the
  Agent is killed, the updater ends with it (not on macOS, see below).
- If the wanted generation is gone, the Agent says so at once and looks at the engine in the background.
  The desktop repeats the scan once when that is done. It waits at most 30 seconds for it, within the
  time budget of the scan, and can be cancelled meanwhile.

**A desktop that was killed.** The desktop holds the write end of the Agent's standard input and
writes nothing to it. The system closes it when the desktop ends in any way, also before the first
connection. The Agent then ends its scanner and updater, and itself. No process number is used, so a
reused one cannot deceive it. An Agent started by hand does this only with `--end-with-input`.

**Consent and schedule.** The desktop's own code decides, not the web page. Without consent to the
present text it does not ask the Agent, and the Agent refuses a request that does not say that the person
has agreed. Consent and the switch for automatic checks are in a small file, `settings`, in the
application data folder; a missing or damaged file counts as no consent. Withdrawing the consent cancels
a running update; an Agent that does not confirm this is stopped, and the desktop reports success only
when it is really gone. The file is read again before every decision, so that a withdrawal in another
window counts here, too. An update that already runs in another window is stopped at that window's next
look, up to a minute later. A withdrawal that could not be written counts in its window until a new
consent.

**Screens.** Updates have one place, the first pane of the Security page; the home and scan pages show
the date and age of the signatures and lead there. A window of its own asks for the consent; the
answer that changes nothing is preselected. It names the server, the sizes, and what the server
learns. If the consent text of the page and of the program differ in version, no consent is asked for.
Every code has words in Turkish and English and appears itself only under "Technical details". The
page asks for the state again every 1.5 seconds while something runs and otherwise every 30 seconds;
asking never starts a check.

| Age, from the newest build date | Shown as |
|---|---|
| Up to 3 days | Normal |
| More than 3 and up to 7 days | Stated, no warning |
| More than 7 days | Home page warns and says what to do; if a check of the last 24 hours proved that there is nothing newer, no update is advised |
| Clock earlier than the build date or a recorded time | No age; the clock is named as the problem |

Age never blocks a scan or changes its verdict. A finding or an incomplete last scan comes before it on
the home page. A result shows the date of the signatures it used and says so if they were more than
seven days old at that time.

| Check | When |
|---|---|
| Automatic | Switched on, and the last proven check is at least 24 hours old. Looked at 10 seconds after the start and then every minute while the program runs. At least 4 hours after the last failure, the last new signatures, and the last attempt of this window |
| Asked for by the person | Not within one hour of a proven check; allowed after a failure |
| Both | Never before the store's wait time |

A time in the future, as after the clock was set back, does not hold up a check; the 4 hours between two
attempts of one window do not depend on the clock. A cancelled update is not recorded as a failure, so
after a restart of the program an automatic check may follow.

**The clock.** Versions are never compared by time, so a wrong clock does not stop updates by itself.
The status says when the clock is earlier than the build date of the signatures or than a recorded
time. Nazar's own wait never lasts longer than 4 hours from now. A wait time from the server is never
shortened. If the clock is later found to be earlier than the moment at which the wait was noticed,
nobody knows how much of it has passed: it then lasts its full length from that moment, not until the
date that the wrong clock gave. If the Agent is killed before it has saved such a wait and the clock is
corrected before the next start, that date counts all the same.

**The updater process**

| | Windows | Linux | macOS |
|---|---|---|---|
| Rights | The user's account at medium integrity, without the privileges that can be removed | Same as the Agent | Same as the Agent |
| Ends with the Agent | Yes, Job object with a single process | Yes, by a parent-death signal | No |
| Memory | At most 1 GiB | At most 1 GiB of address space | No limit |
| Time | At most 15 minutes, can be cancelled | Same | Same |
| Environment | `SystemRoot`, and `OPENSSL_CONF=NUL` | `OPENSSL_CONF=/dev/null` | Same as Linux |

It does not run at the scanner's low integrity level, because Windows then refuses it the user's
certificate store and HTTPS fails. The system therefore does not limit where it writes. The scanner's
own confinement is unchanged. On Linux and macOS only the start and the end were built, for a stand-in
program; there is no pinned manifest for these systems, so no update can run there.

**Named limits**

- If a mirror consistently claims an old version to be the newest, "already current" is wrong. The build
  date shows this.
- The checksums in the store show damage, not a deliberate change by a program of the same user.
- The free disk space is checked before the start only. An updater that has more than 1 GiB in its
  staging directory, as with an answer without an end, is stopped.
- The updater follows a redirection of the server to another address, which then learns the same as the
  server. What comes from there has to pass the same verification.
- The switch survives the end of a process at every step; a power failure has not been tried.

## Configuration

The Agent reads absolute directories from its own environment:

| Setting | Content |
|---|---|
| `NAZAR_CLAMAV_ENGINE_DIR` | Program files that match the pinned manifest |
| `NAZAR_CLAMAV_DB_DIR` | Signature files of the developer. They come before the store, and updates are then off |
| `NAZAR_CLAMAV_STORE_DIR` | Signature store, made by the Agent when needed. The desktop sets it |
| `NAZAR_CLAMAV_TEMP_DIR` | Existing directory for temporary files, in which the user may make folders. On Windows the Agent gives only its own new folder in it to the user, the administrators, and the system; nothing else is changed |

The engine needs its program files, the temporary directory, and one of the two signature
directories. Without any of them, or with the store alone, it is `not_configured`; with only some it is
`unavailable`. An engine directory without the updater's files still scans; updates are then
`updater_missing`.

These settings are meant for development only; a trial build gives all four itself. The Agent does not check the release channel when it
reads them. The desktop does: a development build gives the Agent a store of its own in the local application
data folder, `signatures/<channel>/store` (on Windows builds until 31 December 2026 kept it in the roaming
part; a folder left there is neither used nor deleted); any other build empties all four settings, makes no folder,
and answers every update command with `not_available`.

## Trial installer for Windows

`npm run desktop:trial` makes an unsigned installer for a few people who know the project. It is no release
and is not published. The cargo feature `trial` keeps the development database channel and changes
where things come from:

- The desktop gives the Agent the engine folder `clamav` of the installation, and the store and the
  temporary folder in the user's local application data. `NAZAR_CLAMAV_DB_DIR` is emptied and
  `NAZAR_SMOKE_DATA_ROOT` is not read, so no `NAZAR_*` setting of the computer counts. The pinned hashes
  stay the check: a missing or changed engine file makes the engine `unavailable`.
- The build has its own identifier (`com.celikbros.nazar.trial`), program name, and folders. It never
  touches the data of another Nazar build.
- The installer carries the desktop, the Agent, the files of the official ClamAV package that the pinned
  lists name (without UnRAR and the daemon), and the licence texts, but no signatures. The build compares
  the hashes before and after copying.
- `THIRD-PARTY-NOTICES.txt` is written by the build from what cargo and the bundler say was linked. A
  part without a licence text stops the build unless the script names it.
- It installs for the current user without administrator rights. Before files are replaced or removed, a
  running Nazar is closed through its window. Uninstalling keeps history, settings, and signatures
  unless the box for deleting them is ticked. A folder link inside that data is removed as a link; what it
  points at stays.

## Known limits and postponed work

- **Cost.** In stage 1 loading the signatures took about 9–13 seconds, and longer under heavy
  load. On 31 December 2026, on one computer, a start took 12.6 seconds, the engine examined about 1 MB per second,
  0.8 MB of programs, and used 1.15 GB of memory. A scan of several parts pays for the loading once per part. A place without
  any file on the computer costs one start as well. The Agent allows two scans at once, which means two engine
  processes of about 1 GB each.
- **Limits.** The limit of 15 minutes for a chosen place is unchanged, so a large folder is examined only in part. A scan
  cannot be continued where it stopped; it begins again from the start. A cancelled scan has no report.
- **Health** describes the check made after the Agent started: program files, version, and
  presence of signatures. After an update it is made again. It does not load the signatures. A damaged
  database, signature files
  without any signature, or an engine that breaks later is noticed by the scan itself; health
  still says `ready`.
- **Change time.** A program can set the change time of a file on Windows deliberately, and some
  file systems give none. A file that was rewritten in place and restored in this way is not
  noticed. The other way round, Windows moves this time when a signed program or library is started
  for the first time; if that happens during the scan, the file counts as changed.
- **Findings per file.** At most 64 findings of the engine are kept for one file. More of them set
  `reportTruncated`, and the scan is `incomplete`.
- **Leftovers.** Only run directories (`nazar-run-…`) that carry the Agent's own lock file are removed at
  the start, and only if that lock is free, or empty ones, left by an Agent killed while it made one. Directories left by builds before this rule stay.
- **Unix, to be done before stage 6.** On macOS an engine outlives an Agent that is killed, because
  nothing there ends it. A file name that contains `": "` can make a result line ambiguous there; an
  ambiguous line counts as unknown and makes the run incomplete, but whether every such name is
  covered has not been examined.
- **Names inside archives** are not shown. The engine prints them unescaped, so a hostile name
  could forge a result line. A finding is reported for the archive as a whole.
- **Paths** that are longer than 1,000 bytes, contain a line break, or (on Windows) are not
  valid Unicode are not handed to the engine; those files are `notExamined`.
- **Not done yet:** the same flow on Ubuntu (stage 6) and a signed release (stage 5).

## Tests

- **Fake engine.** A small program imitates the scanner: crash, hang, contradictory exit code,
  unknown lines, wrong version, changed program files. These tests need no ClamAV and run
  everywhere, including continuous integration.
- **Coverage inspector.** Tests build archives in memory and also check randomly altered ones.
- **Updates.** Two small programs imitate the updater and the scanner. The tests cover every outcome,
  planted links, two stores at once, a scan that holds a generation, and a process that ends after
  each single step of an update. With the real programs the tests ask a server on `127.0.0.1` that
  hands out official files; they need `freshclam` and its libraries in the engine directory and never
  ask the official server. That other source exists only in test builds (`test-local-source`): a build
  without debug assertions fails with it, it accepts only `127.0.0.1`, and no setting can choose it.
- **Agent.** Tests cover the classes, the overall level, the report limits, cancellation, the parts, both
  limits, a failing engine, changing signatures, and files that lie only in the cloud at each of the looks.
  Whether a file does is answered by the test itself. The quick scan is tested with a computer made up by the test;
  one further test asks Windows for the real folders, entries, and programs, and opens none of them. For updates they run the Agent as a process of its own and ask it over IPC: start,
  cancel, progress, scans in every phase, a lost generation, the way back, an Agent or a desktop killed
  in every phase, a store changed by hand, two Agents on one store, a wrong clock, twenty updates in a
  row, and, with the real programs, a faulty server.
- **Desktop.** Tests cover the consent file, the schedule with a clock that can be set, the single
  repetition of a scan, and the release channels.
- **Real engine.** These tests use harmless files and signatures of our own; some also load the
  official signatures. They run only when `NAZAR_CLAMAV_ENGINE_DIR` and `NAZAR_CLAMAV_DB_DIR`
  are set. Otherwise each prints that it did not run, but the test tool counts it as passed and
  shows the note only with `cargo test -- --nocapture`. They do not run in continuous
  integration.

No test uses real malware. The tests show that gaps and failures are reported; they say nothing
about how much malware ClamAV detects.
