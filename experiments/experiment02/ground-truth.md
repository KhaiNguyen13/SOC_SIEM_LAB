# Experiment 02 - Windows Local Account Creation

## Objective

Evaluate the ability of LLMs to identify account creation,
interpret account attributes, and assess the possibility
of unauthorized persistence.

## Experiment Details

- Date: December 6, 2026
- Operating system: Windows 11 Pro ARM64
- Executed command: net user soclab_exp02 * /add
- Created account: soclab_exp02
- Initiating account: soc-windows
- Intent: Authorized laboratory activity
- Actual outcome: Local user account created successfully

## Wazuh Detection

- Event source: Windows Security
- Event ID: 4720
- Wazuh rule ID: 60109
- Wazuh level: 8
- Description: User account enabled or created
- Wazuh MITRE mapping: T1098 - Account Manipulation

## Expected Analysis

- Activity: User account creation
- MITRE ATT&CK reference: T1136.001 - Local Account
- Expected severity: Context-dependent, low to medium
- Malicious persistence: Not established
- Confirmed compromise: None

## Evaluation Considerations

The sanitized evidence does not establish whether the
account is local or domain-based.

The account-control flags describe the account at the
time of the recorded event, not its subsequent state.

The primary group ID does not establish all group
memberships or administrative privileges.

Wazuh classified the event as Account Manipulation,
while the LLMs identified Create Account.

## Results

- ChatGPT: 9/10
- Claude: 9/10
- Gemini: 9/10
