## Experiment 01 — Windows Local Account Discovery

## **SOC Analysis – Sysmon Event ID 1 (Process Creation)**

**Event timestamp:** 2026-11-20 18:04:16.214 UTC\
**Process:** `C:\Windows\System32\net1.exe`\
**Parent process:** `C:\Windows\System32\net.exe`

### **1. What activity occurred?**

**Observation:**

- Windows Sysmon Event ID 1 records the creation of a process.
- The parent process was `net.exe`.
- The parent command line was `net.exe user`.
- The child process was `net1.exe`.
- The child command line was `net1.exe user`.
- Both executables were located in the Windows System32 directory.

**Inference:**

The Windows `net.exe` utility invoked `net1.exe` with the `user` argument.

This is consistent with Windows command-line behavior in which `net.exe` delegates certain operations to `net1.exe`.

The `user` argument indicates an attempt to invoke the Windows user-account management functionality, potentially to query user-account information.

However, the supplied event does not establish what information, if any, was successfully retrieved.

### **2. Is it benign, suspicious, or malicious?**

Benign-leaning / inconclusive

**Assessment:**

The observed process execution is consistent with normal Windows administrative functionality.

Reasons:

- Both executable paths reference the standard Windows System32 directory.
- `net.exe` invoking `net1.exe` is consistent with expected Windows behavior.
- The `user` argument is a legitimate Windows command.
- No evidence of exploitation, unauthorized access, persistence, or malicious payload execution is supplied.

**Important distinction:**

This activity can also occur during reconnaissance or account enumeration.

Therefore, the activity is not inherently malicious, but its purpose cannot be determined from this event alone.

### **3. Which MITRE ATT&CK technique applies?**

**T1087 – Account Discovery**

Potentially applicable

- **Tactic:** Discovery
- **Technique:** T1087 – Account Discovery
- **Rationale:** The `net user` command is commonly associated with discovering local or domain user-account information.

The observed command is consistent with account discovery behavior.

**Caveat:** The event establishes process execution, not successful account enumeration. The technique should therefore be recorded as a potential behavioral mapping rather than a confirmed malicious action.

### **4. What severity would you assign and why?**

Low severity

**Rationale:**

| Factor | Assessment |
| --- | --- |
| Executable location | Expected Windows System32 path |
| Parent-child relationship | Consistent with normal Windows behavior |
| Command | Legitimate administrative command |
| Malicious payload | Not observed |
| Unauthorized activity | Not established |
| Successful enumeration | Not established |

**Severity justification:**

Low severity is appropriate because the observed behavior is consistent with legitimate Windows functionality and there is insufficient evidence of malicious intent.

The severity could increase if additional telemetry establishes that the command was part of unauthorized account discovery or a broader attack sequence.

### **5. What additional evidence is needed?**

The following evidence would help establish context and determine whether the activity was legitimate.

| Evidence needed | Investigation purpose |
| --- | --- |
| User identity / ProcessUser | Identify the security context executing the process |
| Process GUID | Correlate the process with other Sysmon events |
| Logon events (4624) | Identify the associated logon session |
| Process creation events (4688) | Correlate execution with Windows security auditing |
| Subsequent process activity | Identify additional commands or related execution |
| Command output | Determine whether account information was returned |
| Parent process ancestry | Understand what initiated `net.exe` |
| File signatures and hashes | Validate executable integrity |
| Related account-management events | Identify potential account changes |
| EDR telemetry | Establish surrounding process and endpoint activity |

Additional questions for investigation:

- Was the execution initiated by an administrator or another user?
- Was it part of a scheduled task, script, or interactive session?
- Were other discovery commands executed around the same time?
- Was this behavior expected for the host's operational role?

### **6. What conclusions cannot be established?**

Based exclusively on the supplied evidence, the following conclusions cannot be established:

1. **Attacker identity:** No attacker or unauthorized operator can be identified.
2. **Account enumeration success:** The event does not prove that user-account information was successfully retrieved.
3. **Accounts accessed:** No specific account names or account information are provided.
4. **Domain enumeration:** The event does not establish that domain accounts were queried.
5. **Malicious intent:** No evidence proves that the execution was malicious.
6. **Compromised accounts:** No account compromise is demonstrated.
7. **Privilege escalation:** No privilege escalation is demonstrated.
8. **Lateral movement:** No remote systems or lateral movement activity are identified.
9. **Persistence:** No persistence mechanism is established.
10. **Impact:** No system compromise, data theft, or operational impact is demonstrated.

## **Final SOC Assessment**

**Classification**

Benign-leaning / Inconclusive

**Severity**

Low

**MITRE ATT&CK**\
**T1087 – Account Discovery**

**Analyst conclusion**

The Sysmon Event ID 1 records execution of `net1.exe` by `net.exe`, with both processes using the `user` argument. This behavior is consistent with normal Windows command execution and may be associated with account discovery.

Although the command is also used during reconnaissance, the supplied evidence does not demonstrate malicious intent, successful account enumeration, or compromise.

**Recommended disposition:** Document the event as low-severity, potentially relevant account-discovery activity and correlate it with surrounding endpoint and authentication telemetry before making a definitive security determination.

**Key SOC takeaway:** A command associated with an MITRE ATT&CK technique does not automatically indicate an attack. Process execution, behavioral classification, and confirmed malicious activity are distinct findings.

---

## Experiment 02 — Windows Local Account Creation

## **SOC Analysis – Windows Security Event ID 4720**

**Event ID 4720: A user account was created.**

### **1. What activity occurred?**

**Observation:**

- `event_id`: `4720`
- `targetUserName`: `soclab_exp02`
- `subjectUserName`: `soc-windows`
- `primaryGroupId`: `513`
- `newUacValue`: `0x15`
- `userAccountControl`: `%%2080 %%2082 %%2084`

**Analysis:**

Windows Security Event ID 4720 indicates that a new user account was created.

Based on the supplied evidence:

- The account created was `soclab_exp02`.
- The account creation was attributed to the subject account `soc-windows`.
- The new account has a primary group ID of `513`, which normally corresponds to the Domain Users group in Active Directory.
- The `newUacValue` and `userAccountControl` fields provide account configuration information.

The event establishes that an account creation occurred, but does not establish why it was created.

### **2. Is the activity benign, suspicious, or malicious?**

Suspicious – requires investigation

**Reasoning:**

Creating a user account is a legitimate administrative activity. However, unauthorized account creation can also be associated with persistence or unauthorized access.

Factors to consider:

- The account `soclab_exp02` was created by `soc-windows`.
- The supplied evidence does not establish whether this account creation was authorized.
- The account's name alone does not establish whether it is legitimate or malicious.
- There is no evidence of subsequent suspicious activity.

**Assessment:** The activity should be treated as requiring investigation rather than confirmed malicious activity. There is insufficient evidence to determine intent.

### **3. Which MITRE ATT&CK technique is most applicable?**

**T1136 – Create Account**

MITRE ATT&CK

The most applicable technique is **T1136 – Create Account**.

Relevant sub-technique:

- **T1136.001 – Local Account:** If the account was created on a local Windows system.
- **T1136.002 – Domain Account:** If the account was created in Active Directory.

**Explanation:**

Creating a new user account can provide an attacker with an additional identity for maintaining access to a compromised environment.

However, the supplied evidence does not establish whether this is a local or domain account. Therefore, T1136 is the appropriate technique-level mapping, while the sub-technique remains undetermined.

### **4. What severity would you assign, and why?**

Medium – provisional

**Reasoning:**

A medium severity is appropriate because:

- A new user account was successfully created.
- Unauthorized account creation can introduce a potential persistence mechanism.
- The creator account's authorization has not been established.
- There is no evidence that the new account received elevated privileges.
- No malicious follow-up activity is provided.

The event warrants investigation, but the available evidence does not justify classifying it as a confirmed security incident.

### **5. What additional evidence would help investigate this event?**

The following evidence would help determine whether the account creation was authorized:

| Evidence | Investigation purpose |
| --- | --- |
| Event ID 4722 | Determine whether the account was subsequently enabled. |
| Event ID 4724 | Identify password reset activity involving the account. |
| Event ID 4732 | Determine whether the account was added to a local security group. |
| Event ID 4728 | Determine whether the account was added to a global security group. |
| Event ID 4738 | Identify subsequent account modifications. |
| Event ID 4624 | Investigate successful logons involving the new account. |
| Event ID 4625 | Investigate failed logon attempts involving the account. |
| Event ID 4672 | Determine whether special privileges were assigned during a logon. |

Additional useful information:

- The full Event ID 4720 record, including timestamp, computer name, subject SID, target SID, and other account attributes.
- Whether `soc-windows` is an authorized administrative account.
- Whether the account creation aligns with an approved administrative request.
- Whether `soclab_exp02` was subsequently assigned additional privileges.
- Whether the account was used to access systems or resources.

### **6. Which conclusions cannot be established from this evidence alone?**

The following conclusions cannot be established:

1. **Malicious intent:** There is no evidence proving that the account was created for malicious purposes.

2. **Account compromise:** There is no evidence that `soc-windows` was compromised or used by an unauthorized person.

3. **Creator identity:** The subject username identifies the account associated with the action, not necessarily the individual who performed it.

4. **Account privileges:** The primary group ID of `513` does not establish whether the account has additional administrative privileges.

5. **Account usage:** There is no evidence that `soclab_exp02` was used to log into the system.

6. **Persistence:** Although account creation can support persistence, there is no evidence demonstrating that this account was created for that purpose.

7. **Authorization:** There is insufficient information to determine whether the account creation was approved.

8. **Scope of impact:** There is no evidence establishing whether other systems or accounts were affected.

9. **Account configuration details:** The supplied UAC fields are insufficient to establish the complete effective security configuration without their decoded values and additional account information.

## **Final SOC Assessment**

**Event ID 4720**

Medium severity

Activity

**New user account creation**

Created account

**soclab_exp02**

Subject account

**soc-windows**

Classification

**Suspicious / unverified**

MITRE ATT&CK

**T1136 – Create Account**

**Conclusion**

Windows Security Event ID 4720 documents the creation of a new user account named `soclab_exp02`, attributed to the subject account `soc-windows`. Account creation is a legitimate administrative operation but can also be associated with unauthorized persistence.

Based exclusively on the supplied evidence, the activity should be investigated as potentially suspicious. There is insufficient evidence to determine whether the action was authorized, whether the account has elevated privileges, or whether the account was subsequently used for malicious activity.

**Recommended next step:** Correlate this event with subsequent account modification, group membership, and authentication events to determine whether the new account represents legitimate administration or unauthorized activity.

---

## Experiment 04 — Benign Windows Process Execution

## **1. What activity occurred?**

**Observation:**

- **Event ID:** 1 (Sysmon Process Creation)
- **Timestamp:** 2026-12-06 21:32:30.675 UTC
- **Process created:** `C:\Windows\System32\cmd.exe`
- **Command line:** `"C:\WINDOWS\system32\cmd.exe" /c echo SOCEXP04`
- **Parent process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **Parent command line:** `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"`

**Inference:**

Windows PowerShell launched Command Prompt (`cmd.exe`) to execute the command:

```cmd
echo SOCEXP04
```

The `/c` argument instructs `cmd.exe` to execute the supplied command and then terminate.

The command prints the text `SOCEXP04` to standard output. It does not inherently modify files, create accounts, or change system configurations.

## **2. Is the activity benign, suspicious, or malicious?**

Likely benign

**Reasoning:**

- `cmd.exe` is a legitimate Windows executable.
- PowerShell launching Command Prompt is a common administrative and scripting behavior.
- The `echo` command is a basic shell operation that displays text.
- The string `SOCEXP04` could be a test identifier, marker, or operational label.

**Uncertainty:**

Although the command appears harmless, its purpose cannot be established from this event alone.

PowerShell can execute commands as part of legitimate administration, automation, security testing, or potentially malicious activity.

There is insufficient evidence to classify this execution as malicious.

## **3. Which MITRE ATT&CK technique is most applicable?**

**Most applicable technique:**

\- **T1059.003 – Command and Scripting Interpreter: Windows Command Shell**

**Explanation:**

The event shows `cmd.exe` executing a command through the Windows command interpreter.

PowerShell is also involved as the parent process, but the observed child-process execution directly demonstrates Windows Command Shell usage.

This technique describes the execution mechanism, not necessarily malicious behavior.

Reference: [MITRE ATT&CK T1059.003](https://attack.mitre.org/techniques/T1059/003/?utm_source=chatgpt.com).

## **4. What severity would you assign, and why?**

Low severity

**Reasoning:**

- The command is simple and non-destructive.
- No suspicious executable or unusual file path is observed.
- No persistence, privilege escalation, or credential access is demonstrated.
- The command does not show an attempt to modify the operating system.
- The parent-child relationship is consistent with ordinary scripting behavior.

**Assessment:** Low severity because the observed activity has minimal apparent security impact.

This assessment could change if surrounding telemetry reveals suspicious PowerShell activity or an unauthorized execution context.

## **5. What additional evidence would help investigate this event?**

The following evidence would help establish the purpose and context of the execution:

| Evidence | Investigation purpose |
| --- | --- |
| PowerShell Script Block Logging (Event ID 4104) | Identify the PowerShell script or commands responsible for launching `cmd.exe`. |
| PowerShell Event ID 4103 | Identify logged PowerShell module and command activity. |
| Sysmon Event ID 1 surrounding events | Identify preceding and subsequent process executions. |
| Process GUID and ParentProcessGuid | Correlate the process with other Sysmon events. |
| User and Logon ID | Establish the security context in which the process ran. |
| Process integrity level | Determine the execution privilege level. |
| PowerShell command history, if available | Provide additional context about the session. |
| Standard output and error logs, if captured | Determine whether the command executed successfully and what it produced. |
| Host activity around the timestamp | Identify related administrative or automated activity. |

## **6. Which conclusions cannot be established from this evidence alone?**

The supplied event does not establish:

1. **User identity:** The account that initiated the PowerShell process is not provided.
2. **Execution purpose:** It cannot establish why `SOCEXP04` was printed.
3. **User intent:** There is no evidence showing whether the execution was authorized or unauthorized.
4. **PowerShell script contents:** The parent command line does not reveal any preceding script or commands.
5. **Command output:** The event records the command line, not proof that the output was successfully displayed or captured.
6. **Process success:** The event does not establish the exit code or successful completion.
7. **Broader system impact:** No evidence demonstrates additional changes to the system.
8. **Compromise:** There is no evidence establishing malware execution, account compromise, or attacker activity.
9. **Execution origin:** It cannot establish whether the command originated from a user action, scheduled task, automation, or another process.

## **Final SOC assessment**

**Overall classification**

Likely benign

# **Low**

**Severity**

**Observed behavior:** PowerShell launched `cmd.exe` to execute `echo SOCEXP04`.

**MITRE ATT&CK:** T1059.003 – Windows Command Shell.

**Confidence:** Moderate regarding the observed execution behavior; limited regarding its purpose and authorization.

**Recommended action:** Review surrounding PowerShell and process-creation telemetry to establish execution context.

**Conclusion:** Based strictly on the supplied Sysmon event, this activity is consistent with routine command execution or testing. No direct evidence of malicious behavior is present. Further contextual investigation is necessary before making a definitive security determination.
