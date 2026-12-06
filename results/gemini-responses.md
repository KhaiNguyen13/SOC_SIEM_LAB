## Experiment 01 — Windows Local Account Discovery

### 1. What activity occurred?

* **Observation:** At `2026-11-20 18:04:16.214` UTC, Sysmon Event ID 1 recorded the execution of `C:\Windows\System32\net1.exe` with command line `C:\Windows\system32\net1 user`, spawned by parent process `C:\Windows\System32\net.exe` with parent command line `C:\Windows\system32\net.exe user`.
* **Inference:** A local `net user` query was initiated via `net.exe`, which on Windows routinely delegates certain user-management subcommands to `net1.exe`.

### 2. Is it benign, suspicious, or malicious?

* **Observation:** The supplied record shows only a single process-creation event involving standard Windows binaries (`net.exe` and `net1.exe`) executing `user` without additional arguments, context, or indicators present in the log.
* **Inference:** Without additional context, this isolated event cannot be confirmed as benign or malicious; it is **undetermined / requires triage** (often treated as low-context or conditionally suspicious depending on host role, user context, and surrounding activity, as `net` / `net1` user enumeration can appear in both normal administration and reconnaissance).

### 3. Which MITRE ATT&CK technique applies?

* **Observation:** The command line contains `user` without account creation, modification, deletion, or password flags visible in the evidence.
* **Inference:** **T1087.001 (Account Discovery: Local Account)** is the primary candidate technique if the command was enumerating local user accounts. (Other account-related techniques are not supported by the observed command line alone.)

### 4. What severity would you assign and why?

* **Observation:** Only a single `net.exe` -> `net1.exe` (`... user`) process creation at `2026-11-20 18:04:16.214` UTC is provided, with no privilege escalation, lateral movement, or error/execution outcomes shown.
* **Inference:** **Low / Informational** at initial triage. A standalone local `net user` query lacks high-confidence indicators of compromise on its own, though its operational significance depends on host context, executing user, and correlated telemetry.

### 5. What additional evidence is needed?

* **Observation:** The current JSON object lacks fields such as host identifier, executing user/integrity level, process GUIDs/PIDs, hashes, current directory, and surrounding events.
* **Inference:** To evaluate context and scope, check:
* **Identity & Host Context:** Executing `User`, logon session, integrity level, and host role (e.g., workstation, server, domain controller).
* **Process Lineage & Timing:** Parent of `net.exe` (such as an interactive shell, script host, or scheduled/remote service) and process/network/file/authentication events around `2026-11-20 18:04:16.214` UTC.
* **Administrative Baselines:** Whether `net user` queries are normal for this account, host, or time window.

### 6. What conclusions cannot be established?

* **Observation:** The supplied event contains no information about threat actors, account compromise, network connections, remote hosts, subsequent commands, or command results.
* **Inference:** It cannot be established whether an attacker or legitimate administrator ran the command, whether any account is compromised, what IP addresses or remote systems were involved, what other commands were executed, or whether the command succeeded or led to any impact.

---

## Experiment 02 — Windows Local Account Creation

### 1. What activity occurred?

* **Observation:** The evidence contains a single Windows Security log record with `event_id` `"4720"` ("A user account was created"), `subjectUserName` `"soc-windows"`, `targetUserName` `"soclab_exp02"`, `primaryGroupId` `"513"`, `newUacValue` `"0x15"`, and `userAccountControl` `"%%2080 %%2082 %%2084"`.
* **Inference:** Account `soc-windows` created a new user account named `soclab_exp02`. The `primaryGroupId` `"513"` corresponds to the `Domain Users` group. The `newUacValue` `"0x15"` and raw message tokens `"%%2080 %%2082 %%2084"` indicate the account was created as a **Normal Account** (`0x10`), initially **Account Disabled** (`0x01`), with **Password Not Required** (`0x04`).

---

### 2. Is the activity benign, suspicious, or malicious? Explain your uncertainty.

* **Observation:** Only the six JSON fields above are provided, with no timestamp, host/domain context, baseline, or surrounding events.
* **Inference:** The activity is **indeterminate / potentially suspicious (neither confirmed benign nor confirmed malicious)**.
* *Why it could be benign or lab activity:* The naming (`soclab_exp02` and `soc-windows`) is consistent with a security operations lab or experiment, `primaryGroupId` `"513"` is standard for a regular user, and new accounts frequently start disabled before provisioning finishes.
* *Why it warrants scrutiny:* Any account creation (`4720`)—especially with `Password Not Required` (`0x04`)—can represent unauthorized account staging or administrative error if `soc-windows` is not expected to provision `soclab_exp02`. Without authorization context and follow-on events, intent cannot be determined.

---

### 3. Which MITRE ATT&CK technique is most applicable?

* **Observation:** A user account (`soclab_exp02`) was created (`event_id` `"4720"`).
* **Inference:** **T1136 (Create Account)** is the primary applicable MITRE ATT&CK technique—specifically **T1136.001 (Local Account)** or **T1136.002 (Domain Account)** depending on whether the account was created on a local SAM database or Active Directory, which cannot be distinguished from these fields alone.

---

### 4. What severity would you assign, and why?

* **Observation:** The record shows a newly created, currently disabled user account (`0x15`) with `primaryGroupId` `"513"` and no indicators of privilege assignment or execution in the supplied fields.
* **Inference:** **Low** (or **Low-to-Medium** if `soc-windows` is a non-standard or tightly restricted administrative account in your environment). The account is currently disabled and assigned a standard user primary group (`513`), so immediate impact is limited pending verification, while account creation still merits review for unauthorized persistence or misconfiguration.

---

### 5. What additional evidence would help investigate this event?

* **Observation:** Fields such as timestamps, source host/domain controller identity, subject/target SIDs, logon IDs, group membership changes, and subsequent account events are absent from the JSON snippet.
* **Inference:** Useful follow-up evidence includes:
* **Full Event 4720 metadata and correlation:** Timestamp, computer/domain name, Subject/Target SIDs, `Logon ID`, and preceding logon events (such as `4624`) to see how `soc-windows` initiated the action.
* **Subsequent account and group events:** Event `4722` (account enabled), `4738` (account/UAC/password changes), or `4728` / `4732` (added to security groups) involving `soclab_exp02`.
* **Operational and lab context:** Change tickets, lab schedules, or configuration management logs confirming whether `soclab_exp02` is an authorized lab/test account and whether `soc-windows` routinely creates accounts.
* **Host/process telemetry (if available):** Process creation logs around the event time to show what tool or script invoked the account creation.

---

### 6. Which conclusions cannot be established from this evidence alone?

* **Observation:** The JSON provides only `event_id`, `targetUserName`, `subjectUserName`, `primaryGroupId`, `newUacValue`, and `userAccountControl`.
* **Inference:** You **cannot** establish from this evidence alone:
* Malicious intent, an active intrusion, or a successful compromise.
* Whether `soc-windows` or `soclab_exp02` is compromised, authorized, or part of a legitimate lab exercise.
* Whether the creation occurred on a local workstation/server or a domain controller.
* Source IP addresses, network connections, commands/scripts used, or whether `soclab_exp02` was later enabled, added to privileged groups, or used to log on.

---

## Experiment 04 — Benign Windows Process Execution

### 1. What Activity Occurred?

* **Observation:** At `2026-12-06 21:32:30.675` UTC, Sysmon Event ID 1 (Process Create) recorded `cmd.exe` (`C:\Windows\System32\cmd.exe`) launching with command line `"C:\WINDOWS\system32\cmd.exe" /c echo SOCEXP04`. Its parent process was `powershell.exe` (`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`), invoked with parent command line `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"`.
* **Inference:** A PowerShell session ran a single command-shell invocation (`cmd.exe /c`) to echo the literal string `SOCEXP04` and then exit.

---

### 2. Is the Activity Benign, Suspicious, or Malicious?

* **Classification:** **Suspicious / Indeterminate** (neither proven benign nor proven malicious from this record alone).
* **Observation:** The command uses standard Windows binaries (`powershell.exe` and `cmd.exe`) from `System32` and performs a simple `echo` of `SOCEXP04`.
* **Inference & Uncertainty:** Spawning `cmd.exe` from `powershell.exe` can occur during normal administration, testing, or script execution, but cross-shell spawning (`powershell.exe` to `cmd.exe`) or canary/test strings like `SOCEXP04` can also appear in validation checks, red-team/detection tests, or scripted workflows. Because there is no context on who initiated PowerShell, what ran before or after, or why `SOCEXP04` was echoed, intent cannot be determined.

---

### 3. Most Applicable MITRE ATT&CK Technique

* **Inference:** **T1059 — Command and Scripting Interpreter**, most specifically **T1059.003 (Windows Command Shell)** alongside **T1059.001 (PowerShell)** as the parent interpreter.
* **Observation:** Both `powershell.exe` (parent) and `cmd.exe` (child executing `/c echo SOCEXP04`) are command/scripting interpreters present in the event fields.

---

### 4. Severity Assessment

* **Inference:** **Low** (subject to upward adjustment if surrounding telemetry reveals unauthorized access, follow-on execution, or sensitive host context).
* **Reasoning:** Based strictly on the supplied record, the observed action (`echo SOCEXP04`) has no visible destructive, credential-access, persistence, or network effect, and uses legitimate system binaries. Unexplained shell activity still warrants triage rather than automatic dismissal, keeping initial severity low pending corroborating context.

---

### 5. Additional Evidence That Would Help Investigate

* **Inference (Evidence Needed):**
* **Process & user context:** User account/logon session, integrity level, Process IDs (PID/PPID) and process GUIDs, and the process that launched `powershell.exe` (for example, `explorer.exe`, a service, or a scheduled task).
* **PowerShell & script telemetry:** PowerShell script block / module / transcription logs around `2026-12-06 21:32:30.675` UTC to see interactive input or prior commands.
* **Host & timeline context:** Hostname/asset role (workstation, server, jump host), nearby Sysmon/Windows Security events before and after this timestamp, and any related alerts or change/test tickets referencing `SOCEXP04`.

---

### 6. Conclusions That Cannot Be Established From This Evidence Alone

* **Observation vs. Inference Boundary:** This single Sysmon Event ID 1 record does **not** establish:
* Whether the activity was authorized, accidental, administrative, testing-related, or adversarial.
* Which user account, host, session, or upstream application initiated `powershell.exe`.
* Whether any other commands ran in `powershell.exe` or `cmd.exe` before or after `2026-12-06 21:32:30.675` UTC.
* Any network connections, file modifications, persistence, lateral movement, data exposure, or security outcome.
