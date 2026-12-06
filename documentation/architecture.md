# System Architecture

## Overview

The virtualized SOC/SIEM environment consists of three ARM64 virtual machines hosted locally using UTM on an Apple M1 MacBook Pro with 8 GB of RAM.

## Virtual Machine Configuration

| Component | Operating System | IP Address |
|---|---|---|
| Host Machine | macOS (Apple M1) | N/A |
| SOC-Wazuh | Ubuntu 24.04 ARM64 | 192.168.70.10 |
| SOC-Linux | Ubuntu 24.04 ARM64 | 192.168.70.20 |
| SOC-Windows | Windows 11 Pro ARM64 | 192.168.70.30 |

## Network Configuration

- Network name: SOC-LAB
- Network type: Host-Only
- Subnet: 192.168.70.0/24
- Static IP addressing
- Wazuh agent communication: TCP 1514
- Wazuh agent enrollment: TCP 1515
- Additional Shared Network adapter on SOC-Wazuh for internet connectivity

## Wazuh Server Components

The centralized Wazuh server runs Wazuh version 4.14.8 and consists of:

- Wazuh Manager: Collects and analyzes endpoint security events.
- Wazuh Indexer: Indexes and stores security alerts.
- Wazuh Dashboard: Provides a visualization and investigation interface.

## Windows Endpoint

The Windows endpoint is configured with Microsoft Sysmon and the Wazuh agent. The agent collects Windows Security events and events from the Microsoft-Windows-Sysmon/Operational event channel.

## Linux Endpoint

The Linux endpoint is configured with the Wazuh agent for centralized security monitoring. Although the endpoint was deployed, Linux events were not included in the final experimental evaluation.

## Security Analysis Workflow

1. Generate controlled security activity on a monitored endpoint.
2. Collect endpoint security telemetry.
3. Forward security events to the Wazuh Manager.
4. Process events and generate corresponding alerts.
5. Export relevant alerts in JSON format.
6. Sanitize evidence using jq.
7. Submit identical evidence to ChatGPT, Claude, and Gemini.
8. Compare model responses against known ground truth.
9. Record evaluation scores and unsupported assertions.

## Resource Management

Due to the limited memory available on the host machine, the Wazuh server was primarily operated alongside one monitored endpoint at a time.

## Security Considerations

The monitored endpoints communicate through a Host-Only network. Raw security logs and credentials are retained locally, while sanitized evidence is used for external AI analysis and public documentation. The AI models do not have direct access to the virtual machines.
