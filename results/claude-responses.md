## Experiment 01 — Windows Local Account Discovery

**Evidence note:** The timestamp is 2026-11-20 18:04:16 UTC (1:04 PM Eastern). The evidence is one Sysmon Event ID 1 record with six fields. Everything below is limited to it.

## 1. What activity occurred?

**Observations**

- `net.exe` was launched with the command line `net.exe user`.
- `net.exe` then created a child process, `net1.exe`, with the command line `net1 user`.
- Both binaries are in `C:\Windows\System32`, their standard location.
- No arguments follow `user` in either command line.

**Inferences**

- `net user` with no arguments lists the local user accounts on the machine where it runs. This is the documented behavior of the command.
- The `net.exe` → `net1.exe` parent/child pair is expected. `net.exe` hands its work to `net1.exe`, so one `net user` invocation normally produces two Sysmon process-creation events. This event is the second of the pair, and it is not a separate action.

## 2. Benign, suspicious, or malicious?

**Indeterminate, leaning benign-to-low-suspicion on this evidence alone.** I would not label it malicious.

- The activity is a standard, signed Windows utility doing what it is designed to do.
- Administrators, help desk staff, scripts, and installers all use `net user` routinely.
- Attackers also use it for local account discovery, so the command is dual-use.
- The event has no features that separate the two cases. There is no unusual path, no masquerading, no encoded or obfuscated content, no remote target, and no account-modification arguments such as `/add` or `/domain`.

Intent depends on who ran it, from where, and in what context. None of that is in the evidence.

## 3. MITRE ATT&CK technique

**T1087.001, Account Discovery: Local Account**, if the activity is adversary-driven. Enumerating local accounts with `net user` is the textbook example for this sub-technique.

Mapping a behavior to a technique describes what the behavior resembles. It is not a finding that an adversary performed it. If this turns out to be routine administration, no technique applies in a threat sense.

## 4. Severity

**Informational to Low.**

Reasons for the low rating:

- It is a read-only enumeration command, with no state change visible in the evidence.
- The binaries and paths are legitimate.
- Alone, this single event gives no basis for escalation.

Factors that would raise severity (none are in the evidence):

- An unusual or compromised user context.
- A suspicious parent chain above `net.exe`, such as an Office application, a script host, or a web server process.
- Execution on a sensitive host, such as a domain controller or server.
- Other discovery commands (`whoami`, `net group`, `net localgroup`, `ipconfig`) run close in time.
- Follow-on account changes or authentication events.

## 5. Additional evidence needed

- **Process context fields missing from this record:** the User, LogonId, Computer name, ProcessId and ParentProcessId, and IntegrityLevel.
- **Full process ancestry:** what launched `net.exe`, in particular whether it was an interactive shell, a script, a scheduled task, a service, or a management tool.
- **Binary integrity:** the file hashes for `net.exe` and `net1.exe` and whether they are signed by Microsoft. These fields are in the standard Sysmon Event 1 but not in this record.
- **Surrounding activity:** other Sysmon events on the same host in the minutes before and after, including related command execution, network connections (Event 3), and file creation.
- **Authentication context:** Windows logon events (4624, 4625) and any account-management events (4720, 4722, 4732) around this time.
- **Baseline:** whether this host, user, or parent process normally runs `net user`, for example in an inventory or compliance script.
- **Host role and ownership:** whether it is a workstation, server, or admin jump box, and who uses it.

## 6. Conclusions that cannot be established

- Who ran the command, or whether it was an interactive user, a script, or an automated process.
- Whether the activity was authorized.
- Whether an adversary, a compromised account, or an insider was involved. Nothing in the evidence supports or excludes any of them.
- What the command returned, or whether the output was captured, saved, or sent anywhere.
- Whether this is part of a larger sequence. This is a single event, so no chain or timeline can be built from it.
- Whether the host is otherwise compromised.
- Whether the command ran locally or against a domain. The command line has no `/domain` flag, so a local scope is the default reading, but the record does not confirm it.
- Whether the binaries are genuine. Their paths are standard, but hashes and signatures are not in the record.

**Recommended disposition:** Treat this as a low-priority triage item. Enrich it with the context above, and escalate only if the surrounding evidence shows an unusual parent, user, or host, or related discovery activity.

---

## Experiment 02 — Windows Local Account Creation

## Observations vs. inferences

**Observed (directly in the evidence):**

- Event ID 4720 is "A user account was created."
- The new account is `soclab_exp02`, created by the subject account `soc-windows`.
- `primaryGroupId` is 513, the well-known RID for Domain Users (the default primary group).
- The UAC decode strings are %%2080, %%2082 and %%2084, which map to *Account Disabled*, *'Password Not Required' - Enabled* and *'Normal Account' - Enabled*.

**Inferred (reasoned, not proven):**

- The naming ("soclab", "exp02") suggests a lab or experiment account. This is a weak signal from naming only.
- The disabled and password-not-required state is consistent with a freshly created account that had no password or enablement step yet.

## 1. What activity occurred?

The account `soc-windows` created a new standard user account, `soclab_exp02`. At creation time the account was disabled, had no password requirement flagged, and had the default Domain Users primary group. Nothing in this event shows the account being enabled, given a password, added to a privileged group, or used to log on.

A note on `newUacValue: 0x15`: I would not decode it as raw `userAccountControl` bits, since that would give SCRIPT + PASSWD_NOTREQD + LOCKOUT, which contradicts the other fields. As far as I know, 4720 commonly displays 0x15 for exactly this disabled / password-not-required / normal-account combination, so the %% codes are the more reliable decode. Confirm against the raw event XML if it matters.

## 2. Benign, suspicious, or malicious?

**Indeterminate, leaning neutral.** The evidence does not support calling it malicious. Account creation is routine administrative activity, and this account is disabled and unprivileged at creation. The default-looking flag state is typical of normal tooling and does not indicate evasion.

The uncertainty comes from missing context. I can't tell whether `soc-windows` is an authorized administrator, whether the creation was expected, or what happened to the account afterward. A single 4720 is a starting point for verification, not a verdict.

## 3. MITRE ATT&CK technique

**T1136 – Create Account**, most likely **T1136.001 (Local Account)** or **T1136.002 (Domain Account)**. Which one depends on whether the event came from a standalone host or a domain controller, and the evidence doesn't say. The mapping describes the behavior class only. It does not imply this instance is adversarial, since the same event is produced by legitimate provisioning.

## 4. Severity

**Informational to Low** as it stands.

- Reasons for low: the account was disabled at creation, its primary group is the unprivileged default, and there is no evidence of logon, privilege assignment, or abuse.
- Escalate to **Medium** if the creation has no matching change ticket or authorization, or if `soc-windows` isn't expected to create accounts.
- Escalate to **High** if the account was subsequently enabled and given a password, added to privileged groups, or used for logons, especially from unusual sources.

## 5. Additional evidence that would help

- **Full 4720 fields**: SubjectDomainName and SubjectLogonId, TargetSid and TargetDomainName, SamAccountName, PrivilegeList, SidHistory, and the event timestamp and source host.
- **Subsequent account events**: 4722 (enabled), 4723 and 4724 (password change or reset), 4738 (account changed), and 4726 (deleted).
- **Group membership changes**: 4728, 4732 and 4756.
- **Target account activity**: 4624 and 4625 logons, Kerberos events 4768 and 4769, and any 4672 special-privilege logons.
- **Subject context**: the 4624 logon that started the `soc-windows` session (logon type, source), and whether that account normally creates users.
- **Process creation**: 4688 or Sysmon data showing how the account was created (for example `net user /add`, PowerShell, or a management console).
- **Host role**: whether the host is a domain controller or a standalone machine.
- **Administrative context**: change tickets or lab documentation, plus whether similar accounts (such as `soclab_exp01`) exist and how they were handled.

## 6. What cannot be established from this evidence alone

- Whether the creation was authorized or part of a planned lab or exercise.
- Whether `soc-windows` was operated by its legitimate owner or misused.
- Whether the account is local or domain-level.
- The tool or method used to create it.
- Whether a password was ever set, or whether the account was later enabled or used.
- Whether it has privileged access through group membership. The primary group ID of 513 says nothing about other memberships.
- Whether this is persistence, lateral movement, or any other adversary objective.
- Any impact or incident outcome.

---

## Experiment 04 — Benign Windows Process Execution

## 1. What activity occurred?

**Observed:**

- Sysmon Event ID 1 (process creation) was logged at 2026-12-06 21:32:30.675 UTC.
- `powershell.exe` (the standard Windows PowerShell 5.1 path) was the parent. Its command line had no arguments: no `-EncodedCommand`, `-File`, `-Command`, or `-NoProfile`.
- It launched `C:\Windows\System32\cmd.exe` with `/c echo SOCEXP04`, which prints the string `SOCEXP04` and exits.
- The `cmd.exe` path in `image` matches the one in the command line (the only difference is case, which is normal on Windows).
- The command line has no output redirection, so nothing indicates the string was written to a file or piped elsewhere.

**Inferred (low confidence):** `SOCEXP04` looks like a deliberate marker string, the kind used in detection tests, lab exercises, or telemetry validation. That reading comes from the string's format, not from any proof.

## 2. Benign, suspicious, or malicious?

On this evidence alone, I'd classify it as **not demonstrably malicious and not clearly suspicious: most consistent with benign or test activity, but unverified.**

- Points toward benign or test: the command is trivial and has no side effects, it uses no obfuscation or encoding, there are no network, download, persistence, or credential-related arguments, and the binaries are in their standard locations.
- Points to residual uncertainty: PowerShell spawning `cmd /c` is a common execution pattern in both administration and attacker tradecraft. It is also slightly odd here, since `echo` is a built-in PowerShell alias, so a person at a prompt wouldn't normally need `cmd` for it. That could mean a script or tool that shells out, a test harness, or something else. A harmless `echo` is also exactly what someone would run to confirm they can execute commands.
- Without user, host role, grandparent process, or surrounding events, I can't tell a benign test from a first-step probe.

## 3. MITRE ATT&CK technique

**T1059.003, Command and Scripting Interpreter: Windows Command Shell**, is the best fit for the observed process. T1059.001 (PowerShell) describes the parent's role and is a secondary mapping.

This mapping describes the capability used, not intent. If the activity turns out to be an authorized test or routine tooling, no technique applies in a threat sense. Nothing in the event supports a more specific technique (for example, anything for defense evasion, persistence, or discovery).

## 4. Severity

**Informational to Low.** I'd lean Informational, with a Low floor pending context.

- Impact: the command has no observable effect beyond printing a string.
- Indicators: there are no high-risk ones (encoded payloads, download cradles, LOLBin abuse, unusual paths, or suspicious parent chain).
- Why not zero: the PowerShell → cmd pattern is a common execution primitive, and the evidence is thin.
- Raise severity if the follow-up evidence below shows no authorization, an unexpected user or host, or related suspicious events.

## 5. Additional evidence that would help

- **Process context:** user, logon ID/session, integrity level, working directory, ProcessGuid and ParentProcessGuid, and both process hashes plus signature status.
- **Process ancestry:** what launched PowerShell, such as `explorer.exe`, a service, WinRM/`wsmprovhost.exe`, SSH, a scheduled task, or an RMM or EDR agent.
- **PowerShell telemetry:** script block logs (4104), module logs (4103), transcripts, and PSReadLine history, to see what produced this call.
- **Adjacent activity:** Sysmon and Windows events just before and after this one (network connections, file creation, registry changes, DNS, other child processes), on this host and its logon session.
- **Search for the marker:** whether `SOCEXP04` appears elsewhere in the environment, including on other hosts or in ticket and exercise records.
- **Authorization context:** purple-team or red-team schedules, change tickets, detection-validation runs, and the host's role and owner.
- **Timestamp check:** confirm the host's clock and log pipeline. The event time (21:32 UTC) is later than the time this request was sent (about 19:01 UTC, per the conversation timestamp), which suggests clock skew, a transcription error, or synthetic data. This is a side observation and doesn't change the analysis.

## 6. What cannot be established from this evidence

- Intent, or whether the activity was authorized.
- Who or what initiated it (a person, a script, a scheduled job, a tool).
- Whether the session was interactive.
- Whether this is a test or exercise, despite the marker-like string.
- Whether the PowerShell parent is the genuine binary. The path is standard, but no hash or signature was supplied.
- Whether anything else ran before or after this event.
- Whether the host or account is compromised, or whether this is part of a larger sequence.
- Where the echoed output went. The command line shows no redirection, but that doesn't exclude capture by the parent process.
- Whether the activity is normal for this host or user, since there is no baseline.
