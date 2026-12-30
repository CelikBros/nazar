# Scan engine integration

[Türkçe](engine-integration.tr.md)

This document describes how an external scan engine is attached to the Nazar Agent. The
first engine is ClamAV 1.5.5. The work belongs to stage 2 of the [roadmap](roadmap.en.md)
and is in progress: it exists for development only, is not shipped to users, and is not
protection. The message format is defined in the [IPC document](ipc-protocol.en.md) and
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

Each scan starts one scanner process, which ends with the scan; a short start before it only
asks for the version. No daemon is used. On Windows the ClamAV daemon offers only a loopback
TCP socket without authentication; in stage 1 another process was able to have it scan a path
and to shut it down. The price is that every scan loads the signatures again.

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

Results received before a failure are kept; every file without a result is `notExamined`.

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
| `examined` | The file was processed and no gap was noticed |
| `structureVerified` | ZIP archive: the structure was checked and hides nothing from the engine. The content was not verified |
| `coverageUnverified` | It is not known whether everything was examined |
| `partiallyExamined` | A part is known to have been left out |
| `notExamined` | The file could not be read, changed, or has no engine result |

The Agent alone computes `overallCoverage`; a client must not show it as better than it is.

| `overallCoverage` | Meaning |
|---|---|
| `no_known_gap` | The content engine ran, and nobody noticed a gap. It does not mean that the files are safe |
| `unverified` | No gap is known, but at least one file is `coverageUnverified` or no content engine is configured |
| `incomplete` | At least one file is partially or not examined, the selection of files or the report was cut short, or a configured engine did not complete its work |

Without a content engine, `examined` means only that the exact-hash engine read the file; the
overall level is then `unverified` at best.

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
| Processes | Job object with a single process, ended together with the Agent | Own process group, ended by the Agent when it stops the scan |
| Memory | At most 3 GiB | No limit |

Named limits: the engine runs under the user's own account on every platform, and the
operating system does not cut it off from the network. Whether a scan opens a connection has
not been measured; this is planned for stage 6.

There is a pinned manifest only for Windows x64. On Linux and macOS a configured ClamAV engine
is therefore reported as `unavailable`; today it can be used only on Windows.

## Configuration

The Agent reads three absolute directories from its own environment:

| Setting | Content |
|---|---|
| `NAZAR_CLAMAV_ENGINE_DIR` | Program files that match the pinned manifest |
| `NAZAR_CLAMAV_DB_DIR` | Signature files |
| `NAZAR_CLAMAV_TEMP_DIR` | Existing directory for temporary files; on Windows the user needs full control of it, as below the user's profile |

Without any of them the engine is `not_configured`; with only some it is `unavailable`. These
settings are meant for development only. The Agent does not check the release channel when it
reads them; nothing in the repository sets them for a shipped build.

## Known limits and postponed work

- **Cost.** In stage 1 loading the signatures took about 9–13 seconds, and longer under heavy
  load; scanning needed about 1 GB of memory. Throughput was measured only on a loaded machine,
  so no speed is stated here. The Agent allows two scans at once, which means two engine
  processes of about 1 GB each.
- **Timeout and cancellation** of a whole scan still return an error without a partial report,
  and the limit of 15 minutes is unchanged. Both were postponed deliberately.
- **Health** describes the check made after the Agent started: program files, version, and
  presence of signatures. It does not load the signatures. A damaged database, signature files
  without any signature, or an engine that breaks later is noticed by the scan itself; health
  still says `ready`.
- **Change time.** A program can set the change time of a file on Windows deliberately, and some
  file systems give none. A file that was rewritten in place and restored in this way is not
  noticed. The other way round, Windows moves this time when a signed program or library is started
  for the first time; if that happens during the scan, the file counts as changed.
- **Findings per file.** At most 64 findings of the engine are kept for one file. More of them set
  `reportTruncated`, and the scan is `incomplete`.
- **Leftovers.** Only run directories that carry the Agent's own lock file are removed at the
  start, and only if that lock is free. Directories left by builds before this rule stay.
- **Unix, to be done before stage 5.** An engine outlives an Agent that is killed there, because no
  Job object ends it. A file name that contains `": "` can make a result line ambiguous there; an
  ambiguous line counts as unknown and makes the run incomplete, but whether every such name is
  covered has not been examined.
- **Names inside archives** are not shown. The engine prints them unescaped, so a hostile name
  could forge a result line. A finding is reported for the archive as a whole.
- **Paths** that are longer than 1,000 bytes, contain a line break, or (on Windows) are not
  valid Unicode are not handed to the engine; those files are `notExamined`.
- **Not done yet:** signature updates (stage 3), result screen and history (stage 4), the same
  flow on Ubuntu (stage 5), bundling and licence notices (stage 6).

## Tests

- **Fake engine.** A small program imitates the scanner: crash, hang, contradictory exit code,
  unknown lines, wrong version, changed program files. These tests need no ClamAV and run
  everywhere, including continuous integration.
- **Coverage inspector.** Tests build archives in memory and also check randomly altered ones.
- **Agent.** Tests cover the classes, the overall level, the report limits, timeout, and
  cancellation.
- **Real engine.** These tests use harmless files and signatures of our own; some also load the
  official signatures. They run only when `NAZAR_CLAMAV_ENGINE_DIR` and `NAZAR_CLAMAV_DB_DIR`
  are set. Otherwise each prints that it did not run, but the test tool counts it as passed and
  shows the note only with `cargo test -- --nocapture`. They do not run in continuous
  integration.

No test uses real malware. The tests show that gaps and failures are reported; they say nothing
about how much malware ClamAV detects.
