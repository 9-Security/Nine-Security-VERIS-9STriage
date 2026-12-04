# Privacy Notes

9STriage is an endpoint evidence collector. It is built to collect bounded metadata for security triage, not personal content.

## Potentially Sensitive Metadata

Even without collecting file contents or browser history, evidence packages may include sensitive metadata such as:

- usernames
- hostnames
- file paths
- process command lines
- remote IP addresses and ports
- service names
- scheduled task commands
- registry persistence values
- download URLs and local file names of Background Intelligent Transfer Service (BITS) jobs
- the first 256 characters of WMI script consumer text (with its length and SHA-256), and WMI event filter queries
- executable hashes
- host names from the Windows DNS client cache (names this computer resolved recently; not linked to a process)
- named pipe names (names only; pipes are not opened or read), which can include product, user or session identifiers chosen by the software that created them

## Where The Package Goes

The scanner writes the evidence package to the output directory on the endpoint. It is uploaded to VERIS
Central only when the scanner is started with `--auto-submit` and a submission token (the dedicated launcher
does this), or when you upload it yourself. If the upload fails, the package stays on disk. The package
manifest is bound to its request with a per-request HMAC key from the signed token, so Central can tell a
package collected for that request from an edited or substituted one.

Review your legal, privacy, and incident-response authorization requirements before running the scanner or uploading evidence.

## Central Analysis

The proprietary VERIS Central service is not included in this repository. Central performs interpretation, scoring, correlation, root-cause analysis, and report generation after evidence is submitted.

### File-Hash Reputation Checks

During analysis, Central may check the SHA-256 hashes of executables in the evidence (for example, running programs, persistence targets, and executables in temporary folders) against the Nine-Security malware analysis platform and third-party threat-intelligence services (such as MalwareBazaar, abuse.ch URLhaus and ThreatFox, VirusTotal, and AlienVault OTX) to identify known malware.

- Only hashes are sent. File contents, file names, paths, hostnames, usernames, and contact details are not.
- A hash is a one-way fingerprint of a file's contents and cannot be used to reconstruct the file.
- Those services may retain the hashes they are queried with under their own policies.

### Address And Domain Checks

Central matches the evidence's public connection addresses and the domain names in it (including DNS cache
entries) against known command-and-control indicators. One check runs against a local index inside Central,
so nothing leaves it. A second check sends those addresses, domain names and the hashes of the most suspicious
executables to Nine-Security's own threat-intelligence service, threat-pulse, which runs on Cloudflare Workers
and does not log or store the values it is asked about. File contents never leave the endpoint.

### Tool Name, Named Pipe And Mutex Checks

Central compares program and autostart file names with a list of known attack and administration tool names,
and named pipe and mutex names with known implant names. Both lists are inside Central; these names are not
sent to any other service for this check.

See also the Nine-Security Privacy Policy: https://nine-security.com/privacy.html

## Tokens And Signing Keys

This repository does not include:

- Central upload tokens
- dedicated launcher submission tokens
- Central private signing keys
- production deployment secrets
- Central API keys

The scanner contains public-key verification logic for signed VERIS tokens. A public key is not a submission token and is not a signing private key.
