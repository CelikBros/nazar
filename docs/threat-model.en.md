# Nazar threat model

[Türkçe](threat-model.tr.md)

## Protected assets

- User files, identity, and network traffic.
- Integrity of scan decisions.
- Integrity of Agent and threat database updates.
- Signing keys and third-party data-source credentials.
- Quarantine records and local security events.

## Untrusted inputs

- Every scanned file, directory, archive, and file name.
- Every IPC message sent by the frontend.
- Every data package and metadata field downloaded from the network.
- Third-party rules, hashes, classifications, and file-type labels.
- File and network events received from the operating system.
- Every startup entry of the registry, every shortcut, and every program path that a quick scan reads.
- Every output line and exit code of an external scan engine and of the signature updater.
- Every signature file the updater has downloaded, until the scanner has verified it.

## Primary threats and controls

| Threat | Required control |
| --- | --- |
| A malicious file crashes a parser | Bounded reads, overflow checks, fuzzing, and process isolation |
| The frontend abuses Agent authority | Allowlisted commands, schema validation, identity checks, and least privilege |
| Another local user connects to IPC | Per-user channel ACL and session authentication |
| A forged threat database update | Pinned root public key, package signature, and service-owned rollback state |
| The database is downgraded | Service-owned high-watermark plus digest-bound active and fallback package identities |
| Third-party data is poisoned | Provenance, staging quarantine, multi-source validation, and revocation lists |
| A false positive causes data loss | Report-only first phase; no deletion without reversible quarantine |
| GUI supply-chain compromise | Locked dependencies, audits, no remote content, and narrow Tauri capabilities |
| A hostile file exploits or crashes the external engine | Separate process per scan with reduced rights and a Job object on Windows; a failed run is reported as incomplete |
| The external engine answers "OK" without examining everything | Proof of a complete run, Nazar's own coverage check, and separate reporting of coverage and findings |
| Engine files are replaced or added | Pinned SHA-256 manifest and version check before every scan; unlisted libraries and certificates are refused |
| Signature files are emptied, or replaced while the engine loads them | The engine must report at least one loaded signature; on Windows the files stay open during the run; both directories are compared before and after it |
| Content hides where neither Nazar nor the engine looks | Names that Windows would change, NTFS data streams, data between ZIP entries, and archives inside other files are reported as gaps |
| A file is exchanged during the scan and its size and time are restored | Comparison of the change time and file identity after the engine run |
| A hostile file name forges a result line of the engine | Names inside archives are never requested; a line counts only if it matches exactly one listed path; paths with line breaks are not handed over; one unknown line makes the run incomplete |
| A startup entry or shortcut leads the quick scan to a trap | Commands are only read, never run and never given to a shell; files on network and cloud drives and files that lie only in the cloud are not opened; what is not understood makes the result incomplete |
| A startup command holds a password | The report and the history name the entry, never its command line; the log names neither |
| A program hides behind a harmless name | The quick scan looks at the first bytes of files with other names before it leaves them out |
| A partial scan is taken for a full one | A quick scan is never better than `unverified`; the report carries its scope, and the desktop refuses a report of another scope |
| A signature update is damaged, cut short, or interrupted | Work on a copy, verification by the scanner itself, and a switch in one step; the previous generation is kept |
| A server delivers older or incomplete signatures, or the updater claims success wrongly | Versions compared before and after and with the highest ever active; only the expected files; exit code 0 alone proves nothing |
| The updater is replaced, taken over, or runs on | Pinned files, no privileges, Job object, memory and time limits; on Windows it ends with the Agent |

## External scan engine

In development builds the Agent can run ClamAV as an external engine. It parses hostile input
in a large code base that Nazar does not control, and it is therefore treated as a component
that can fail or be taken over. How the controls work is described in
[scan engine integration](engine-integration.en.md). These limits remain:

- The engine runs under the user's own account. On Windows its rights are lowered so that it
  cannot change the user's files, but it can read them. On Linux and macOS it has the same
  rights as the Agent; there is no pinned manifest for these systems, so ClamAV cannot be used
  there yet.
- The operating system does not cut the engine off from the network. An engine that has been
  taken over could send out what it can read.
- In the preview the engine directory can be written by the user. The manifest detects changed
  program files, but it does not protect against a process of the same user that also changes
  the Agent, its settings, or the signature directory. Official signature databases are verified
  by ClamAV when it loads them; other signature files are only named in the report.
- Nazar's coverage check does not notice damaged compressed data in a well-formed archive, gaps
  inside nested archives, data in the comments and extra fields of an archive, the content of a
  `Zone.Identifier` stream, or an archive inside another file whose header was altered.
- On Windows a program can also restore the change time of a file it has exchanged in place; this
  is not noticed.
- On macOS the engine outlives an Agent that is killed, and on Linux and macOS a file name containing
  `": "` can make a result line ambiguous. Both are to be settled before the engine is used there.

## Signature updater

In development builds the Agent can start the official program `freshclam` to download signatures. How it
works is described in [scan engine integration](engine-integration.en.md). It is
the first program of Nazar that needs the network, and it has more rights than the scanner:

- Without the person's consent nothing contacts the network. The desktop's own code decides this, not the
  web page, and the Agent refuses a request that does not say that the person has agreed. The consent is in
  a file of the user; another program of the same user can change it, or start the updater itself.
- On Windows it runs under the user's account at medium integrity, without the privileges that can be
  removed. At the scanner's low level HTTPS does not work. The system does not limit where it writes, so
  an updater that has been taken over could change the user's files. What it downloads is examined by
  the scanner at low integrity before it is used.
- If the Agent runs as an administrator, the updater keeps the membership in the administrators' group.
  The Agent is not meant to run in this way.
- It trusts every root certificate in the Windows store, also those that other programs have added. Such
  a program can read the connection. It cannot forge databases, because these are signed by their publisher.
- It leaves the device with: a DNS query, the IP address, and its version, operating system, architecture,
  a random identifier that stays the same, and the date of the signatures present
  (`If-Modified-Since`). No file names, hashes, or results. If the server redirects it, the other address
  learns the same.
- Consent that is withdrawn in one window stops an update that runs in another window up to a minute later.
- The store belongs to the user. Its checksums and its highest versions do not protect against a process
  of the same user that changes them deliberately. The limits of the next section apply here, too.
- A server that keeps claiming an old version to be the newest can hold updates back unnoticed; only the
  build date shows it.
- On Linux and macOS it would have the rights of the Agent, and on macOS it would outlive an Agent that is
  killed. There is no pinned manifest for these systems, so it cannot be used there yet.

## Rollback-protection boundary

Current builds keep user-owned database state in separate `demo`, `preview`, and
`stable` stores. Development accepts only the harmless demo package that matches both
the built-in demo public key and the exact pinned package digest. Preview and stable
builds require an externally supplied, build-selected public key that is not the demo
key. The implementation does not guarantee that preview and stable use different keys;
that remains an external release-policy decision.

Within the selected channel store, the preview rejects a candidate whose
`releaseSequence` does not exceed the signed active package, provided that store
remains intact. This is not protection against deletion or replacement of the active
package or release-state files by a same-user process, an administrator/root attacker,
or a rollback of the complete disk, backup, or virtual-machine snapshot.

The production design requires the privileged service to own a persistent high-watermark
and bind it to the exact digests of the authorized active and fallback packages. Missing,
corrupt, or inconsistent state must fail closed and report protection as unavailable;
the Agent must not reconstruct trust from arbitrary package files or silently start with
an empty database.

## Privacy assumption

Local scanning is the default. File content or hashes do not leave the device unless
the user explicitly enables a documented cloud feature.

## Out-of-scope claims

The first vertical slice does not provide complete endpoint protection, zero-day
detection, automatic remediation, firewall, or VPN. The interface does not present
those features as active.
