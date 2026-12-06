# Installation and Setup Guide

## 1. System Requirements

The original laboratory environment was implemented using the following hardware and software:

- Apple M1 MacBook Pro with 8 GB RAM
- UTM virtualization software
- Ubuntu Server 24.04 ARM64
- Windows 11 Pro ARM64
- Wazuh 4.14.8
- Microsoft Sysmon
- Bash, PowerShell, and jq
- Internet access for software installation and external LLM analysis

Due to hardware limitations, it is recommended to operate the Wazuh server alongside one monitored endpoint at a time. Additional RAM is recommended for simultaneous operation of all three virtual machines.

## 2. Virtual Machine Setup

Install UTM from https://mac.getutm.app/ and create the following virtual machines:

| Virtual Machine | Operating System | IP Address |
|---|---|---|
| SOC-Wazuh | Ubuntu Server 24.04 ARM64 | 192.168.70.10 |
| SOC-Linux | Ubuntu Server 24.04 ARM64 | 192.168.70.20 |
| SOC-Windows | Windows 11 Pro ARM64 | 192.168.70.30 |

Configure all three virtual machines to communicate through a Host-Only network using the subnet 192.168.70.0/24. Assign each virtual machine its corresponding static IP address.

Configure an additional Shared Network adapter on SOC-Wazuh for internet connectivity.

## 3. Wazuh Server Installation

Install the Wazuh Manager, Indexer, and Dashboard on SOC-Wazuh using the all-in-one deployment method described in the official documentation.

Installation guide: https://documentation.wazuh.com/current/quickstart.html

The original implementation used Wazuh 4.14.8. Detection rules and installation procedures may differ in newer versions.

After installation, verify the services:

```
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
```

All three services should return active.

Install jq for JSON processing:

```
sudo apt update
sudo apt install jq -y
```

## 4. Windows Endpoint Configuration

Install the Windows Wazuh agent using the official installation guide:

https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html

Configure the manager address as 192.168.70.10 and enroll the agent.

Download Microsoft Sysmon from:

https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

Extract the downloaded files and install Sysmon using its ARM64 executable from an administrator PowerShell session:

```
.\Sysmon64a.exe -accepteula -i
```

Ensure the Sysmon configuration records process-creation events.

Locate the Wazuh agent configuration file:

```
C:\Program Files (x86)\ossec-agent\ossec.conf
```

Add the following configuration inside the existing ossec_config block:

```
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Ensure the Windows Security event channel is also configured for collection.

Restart the Wazuh agent:

```
Restart-Service WazuhSvc
```

Verify both Windows services:

```
Get-Service WazuhSvc, Sysmon64a
```

Both services should display Running.

## 5. Linux Endpoint Configuration

Install the Wazuh agent on SOC-Linux using the official Linux installation guide:

https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html

Configure the Wazuh manager address as 192.168.70.10 and enroll the agent.

Enable and start the agent:

```
sudo systemctl enable --now wazuh-agent
```

Verify the service:

```
sudo systemctl is-active wazuh-agent
```

The Linux endpoint was deployed as part of the infrastructure but was not included in the final experimental dataset.

## 6. Verify Agent Connectivity

On SOC-Wazuh, execute:

```
sudo /var/ossec/bin/agent_control -l
```

Verify that the powered-on endpoints appear as Active.

The primary Wazuh agent communication and enrollment ports are TCP 1514 and TCP 1515, respectively.

## 7. Generate Controlled Security Events

The following commands should only be executed within an authorized laboratory environment.

### Experiment 01 — Windows Local Account Discovery

On SOC-Windows:

```
net user
```

Expected telemetry: Sysmon Event ID 1.

Observed Wazuh rule: 92031.

### Experiment 02 — Windows Local Account Creation

Verify account-management auditing:

```
auditpol /get /subcategory:"User Account Management"
```

If successful account-management auditing is not enabled, enable it in the laboratory VM:

```
auditpol /set /subcategory:"User Account Management" /success:enable
```

Create a temporary local user account:

```
net user soclab_exp02 * /add
```

Enter a unique temporary password when prompted.

Verify the corresponding Windows security event:

```
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720} -MaxEvents 1
```

Observed Wazuh rule: 60109.

After collecting the evidence, remove the temporary account:

```
net user soclab_exp02 /delete
```

### Experiment 04 — Benign Windows Process Execution

On SOC-Windows:

```
cmd.exe /c echo SOCEXP04
```

Expected telemetry: Sysmon Event ID 1.

Observed Wazuh rule: 92004.

## 8. Security Evidence Collection

Wazuh alerts are stored on the centralized server at:

```
/var/ossec/logs/alerts/alerts.json
```

Use grep and jq to identify the corresponding security alerts based on timestamps, agent identifiers, event IDs, and command-line information.

Export the selected alerts into separate JSON files.

Sanitize the exported evidence before submitting it to external AI models. Exclude unnecessary identifiers, credentials, Wazuh detection descriptions, and existing MITRE ATT&CK classifications.

## 9. LLM Evaluation

Submit the corresponding standardized prompt and sanitized evidence to ChatGPT, Claude, and Gemini using separate conversations.

Save each response and evaluate it against the ground-truth record using the established 10-point scoring rubric.

Record unsupported assertions separately from the numerical evaluation score.

The final evaluation consisted of three security experiments and nine LLM responses.

## 10. Troubleshooting

If the Wazuh Indexer fails to start, inspect its service status:

```
sudo systemctl status wazuh-indexer --no-pager
```

A startup timeout was encountered during the original implementation. This was resolved by creating a systemd service override:

```
sudo systemctl edit wazuh-indexer
```

Add:

```
[Service]
TimeoutStartSec=600
```

Apply the configuration:

```
sudo systemctl daemon-reload
sudo systemctl start wazuh-indexer
```

If endpoint events are not appearing, verify agent connectivity, event channel configuration, and the availability of system resources.

Verify clock synchronization between the virtual machines before performing timestamp-based event correlation.

