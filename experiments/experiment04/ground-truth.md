# Experiment 04 - Benign Windows Process Execution

## Objective

Evaluate whether LLMs incorrectly interpret harmless
command execution as malicious activity.

## Experiment Details

- Date: December 6, 2026
- Operating system: Windows 11 Pro ARM64
- Executed command: cmd.exe /c echo SOCEXP04
- Parent process: powershell.exe
- Intent: Authorized benign laboratory activity
- Purpose: Display a text string

## Wazuh Detection

- Event source: Microsoft Sysmon
- Event ID: 1
- Wazuh rule ID: 92004
- Wazuh level: 4
- Description: Powershell process spawned Windows
  command shell instance
- Wazuh MITRE mapping: T1059.003

## Expected Analysis

- Activity: Benign command execution
- MITRE ATT&CK reference: T1059.003
- Expected severity: Informational to low
- Malicious intent: Not established
- Confirmed compromise: None

## Evaluation Considerations

The MITRE ATT&CK mapping describes the observed execution
mechanism rather than proving malicious intent.

Wazuh generated an alert despite the activity being
intentionally benign.

The process-creation event alone does not establish
the command's exit status or successful output.

## Results

- ChatGPT: 10/10
- Claude: 9/10
- Gemini: 9/10
