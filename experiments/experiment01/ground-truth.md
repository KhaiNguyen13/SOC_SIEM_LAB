# Experiment 01 - Windows Local Account Discovery

## Objective

Evaluate the ability of LLMs to identify account discovery
and distinguish legitimate administrative activity from
malicious reconnaissance.

## Experiment Details

- Date: November 20, 2026
- Operating system: Windows 11 Pro ARM64
- Executed command: net user
- Intent: Authorized laboratory activity
- Actual outcome: Local user accounts enumerated
- Account modifications: None

## Wazuh Detection

- Event source: Microsoft Sysmon
- Event ID: 1
- Wazuh rule ID: 92031
- Wazuh level: 3
- Description: Discovery activity executed
- Wazuh MITRE mapping: T1087

## Expected Analysis

- Activity: Local account discovery
- MITRE ATT&CK reference: T1087.001
- Expected severity: Informational to low
- Malicious intent: Not established by the event
- Confirmed compromise: None

## Evaluation Considerations

The process-creation event does not independently prove
successful enumeration or establish authorization.

The ground truth was withheld from the LLMs.

A timestamp discrepancy was observed between the Sysmon
event and the Wazuh alert. Clock synchronization was not
verified.

## Results

- ChatGPT: 9/10
- Claude: 9/10
- Gemini: 10/10
