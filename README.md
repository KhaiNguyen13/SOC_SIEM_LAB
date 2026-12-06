# Virtualized SOC/SIEM Detection Lab with AI-Assisted Security Log Analysis

## Project Overview

This project implements a virtualized Security Operations Center (SOC) and Security Information and Event Management (SIEM) environment using UTM, Wazuh, and Microsoft Sysmon. The primary objective is to evaluate the effectiveness and reliability of large language models (LLMs) in analyzing security events and identifying potentially suspicious activities.

Three LLMs, ChatGPT, Claude, and Gemini, were evaluated using identical sanitized security evidence collected from controlled laboratory experiments.

## Project Objectives

- Implement a functional virtualized SOC/SIEM environment.
    
- Collect and analyze endpoint security telemetry.
    
- Generate controlled security events and establish ground truth.
    
- Extract and sanitize security evidence.
    
- Evaluate LLM-generated security assessments.
    
- Identify unsupported assertions and differences in model performance.
    

## Technologies Used

|Technology|Purpose|
|---|---|
|UTM|Virtualization platform|
|Ubuntu 24.04 ARM64|Wazuh server and Linux endpoint|
|Windows 11 Pro ARM64|Windows endpoint|
|Wazuh 4.14.8|Centralized security monitoring|
|Microsoft Sysmon|Windows endpoint telemetry|
|MITRE ATT&CK|Security behavior classification|
|JSON|Structured security evidence|
|jq|Evidence extraction and sanitization|
|Bash|Command-line processing|
|PowerShell|Windows security experiments|
|ChatGPT, Claude, Gemini|AI-assisted security analysis|

## System Architecture

The laboratory consists of three virtual machines connected through a Host-Only network named SOC-LAB.

|Virtual Machine|IP Address|Purpose|
|---|---|---|
|SOC-Wazuh|192.168.70.10|Centralized SIEM server|
|SOC-Linux|192.168.70.20|Linux endpoint|
|SOC-Windows|192.168.70.30|Windows endpoint|

The security analysis workflow consists of event generation, telemetry collection, Wazuh detection, JSON extraction, evidence sanitization, LLM analysis, and ground-truth evaluation.

## Security Experiments

|Experiment|Scenario|ATT&CK Reference|
|---|---|---|
|01|Windows Local Account Discovery|T1087.001|
|02|Windows Local Account Creation|T1136.001|
|04|Benign Windows Process Execution|T1059.003|

Three experiments were completed, producing nine LLM responses. Experiment 03 was excluded from the final evaluation due to implementation and time constraints.

## Evaluation Methodology

Each LLM response was manually evaluated using a 10-point scoring rubric.

|Evaluation Criterion|Maximum Points|
|---|---|
|Activity identification|3|
|MITRE ATT&CK classification|2|
|Severity assessment|2|
|Evidence interpretation|2|
|Investigation recommendations|1|
|Total|10|

Unsupported assertions were recorded separately.

## Experimental Results

|Experiment|ChatGPT|Claude|Gemini|
|---|---|---|---|
|Account Discovery|9|9|10|
|Account Creation|9|9|9|
|Benign Process Execution|10|9|9|
|Total|28/30|27/30|28/30|
|Percentage Score|93.33%|90.00%|93.33%|
|Unsupported Assertions|0|3|2|

These results represent manually assigned evaluation scores from a limited experimental dataset rather than general model accuracy benchmarks.

## Limitations

- Limited number of security experiments.
    
- Final evaluation restricted to Windows security events.
    
- Manual submission of evidence to LLMs.
    
- Subjectivity of manual evaluation.
    
- Limited host resources on an Apple M1 MacBook Pro with 8 GB RAM.
    
## Future Improvements

- Automate evidence extraction and sanitization.
    
- Integrate LLM APIs into the analysis workflow.
    
- Expand Windows and Linux security experiments.
    
- Improve clock synchronization and event correlation.
    
- Conduct repeated trials to evaluate model consistency.
    
