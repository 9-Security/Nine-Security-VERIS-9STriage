# 9STriage Collection Scope

This document summarizes the endpoint metadata that 9STriage may collect. The scanner is designed to collect evidence for later Central-side analysis. It does not produce final malicious or benign verdicts.

## Process Metadata

9STriage may collect:

- process name
- PID
- parent PID, with a check for reused parent PIDs (a PID that now belongs to a newer process is not reported as the parent)
- parent and grandparent process context when available
- process command line
- image path
- normalized image path
- image SHA-256 when the executable is readable and within bounded size limits
- file created and modified timestamps
- file size
- process start time
- owner
- session ID
- executable architecture
- token elevation state
- publisher/company metadata when available from file version information
- file signature metadata when available: the embedded or catalog signature is verified (WinVerifyTrust), and the certificate subject, issuer, thumbprint, validity timestamps and verification status are recorded

## Network Metadata

9STriage may collect:

- TCP connection metadata (IPv4 and IPv6), including non-established states such as SYN_SENT, TIME_WAIT and CLOSE_WAIT
- TCP listener metadata
- UDP endpoint metadata
- local and remote address
- local and remote port
- connection state
- owning PID
- process context for the owning PID when available
- owning-process identity and signature metadata when available (bounded in time; when the budget is short, only cheap fields such as name, path and command line are recorded)
- DNS client cache entries: the host names this computer resolved recently and their record type (A, AAAA and CNAME only, at most 500 entries). The cache does not record which process made a lookup, so these entries carry no process context.

## Memory Metadata

9STriage may collect memory-region metadata such as:

- executable private memory region indicators
- RWX region indicators
- mapped RWX region indicators
- high-entropy region indicators
- suspicious executable region hints
- memory anomaly counts per process
- region base address
- region size
- memory protection flags
- region type
- entropy sample value when computed

The scanner records memory metadata and bounded samples needed to compute entropy. It does not upload arbitrary process memory dumps.

## Persistence Metadata

9STriage may collect persistence-related metadata such as:

- registry Run / RunOnce values, including the WOW6432Node and Policies\Explorer\Run keys
- service configuration metadata
- service start account metadata
- scheduled task inventory and task action metadata (all actions are checked; up to 8 executable actions per task are recorded)
- Image File Execution Options entries (Debugger, VerifierDlls, GlobalFlag and SilentProcessExit monitor process)
- startup folder entries
- Winlogon `Shell`, `Userinit`, `Taskman` and `AppSetup` values (machine and current-user keys) and `Winlogon\Notify` DLL registrations, with a flag for whether each value equals the Windows default
- WMI event subscriptions: consumer name and type; the command line or executable a CommandLineEventConsumer runs; for an ActiveScriptEventConsumer the scripting engine, script file name, script length, SHA-256 of the script text and its first 256 characters; and the name and WQL query of the bound event filter
- per-user COM class registrations (`HKCU\Software\Classes\CLSID`, native and WOW64 views, up to 512 per view): CLSID, server type (`InprocServer32`, `LocalServer32` or `TreatAs`), server path, threading model, and whether the registration overrides a machine-wide class with the same CLSID
- Background Intelligent Transfer Service (BITS) jobs (up to 50): display name, job ID, state, owner SID, notification flags, the notification command line if one is set, and up to 3 files per job (remote URL and local file name, each truncated to 256 characters)
- driver and minifilter inventory metadata
- executable path, command line, publisher, hash, and signature metadata for persistence targets when available

Enumerating BITS jobs uses the BITS COM API; if the BITS service is idle, Windows starts it for the call. WMI subscriptions, per-user COM classes and BITS jobs are read last, so a scan that runs short of time may omit them (the evidence records which sections were cut short).

## Artefact And Integrity Metadata

9STriage may collect selected forensic artefact metadata and integrity indicators, including bounded event log indicators (log service and audit-log events such as 104, 1100, 1102 and 4719), prefetch or recent execution metadata, hosts file indicators, and basic system binary integrity metadata.

It also records:

- Named pipe names: the names under `\\.\pipe\` (at most 2,000; counting stops at 20,000). Only names are recorded; no pipe is opened and nothing is read from or written to any pipe.
- Known mutex names: whether any name on a short built-in list exists on the host. The list (`scanner-engine/Probes/KnownMutexList.cs`, version 1.1.0) holds mutex names that public malware analyses report (WannaCry, Poison Ivy, Remcos), each with its source, plus one lab self-test name. Each name is checked read-only with `OpenMutexW` in the global namespace, the scanner's own session and the other log-on sessions; the scanner never creates a mutex and never lists the handles of other processes. Only names on the list can be reported.

## Consistency Metadata

To spot processes hidden from one view, 9STriage compares the process lists from three sources (Toolhelp, WMI and `tasklist`) and checks whether socket owners appear in them. It records the counts and differences.

## Observation Window

When the token grants one, the scanner samples the process list and TCP table during a bounded observation window after collection, to record short-lived processes and connections. It records when each entity was first and last seen and whether it appeared only during the window.

## Collection Gap Metadata

9STriage may record collector status and gap metadata such as:

- collector success or failure
- access denied conditions
- partial data conditions
- collector time budget and timeouts
- observation window duration actually used
- short-lived process or network activity suspicion
- skipped collector reason

## Run-Time Budget

The token's profile sets one wall-clock budget for collection and observation together (fast 60 s, observe 180 s, escalated 600 s). When a collector runs out of its share it stops and records the gap instead of running on. See [BUILD.md](BUILD.md).

## What 9STriage Does Not Collect

9STriage is not designed to collect:

- browser history
- browser cookies
- saved passwords
- API keys or secrets by searching user files
- document contents
- email contents
- chat or message contents
- screenshots
- keystrokes
- clipboard contents
- webcam or microphone data
- arbitrary recursive directory listings
- arbitrary file uploads
- full process memory dumps
- proprietary VERIS Central scoring or report data

## Important Note

Evidence metadata can still be sensitive. Command lines, usernames, paths, remote addresses, resolved host names, persistence commands, BITS download URLs, and the beginning of WMI script text may reveal operational details. Only run the scanner on systems where you are authorized to collect endpoint triage metadata.
