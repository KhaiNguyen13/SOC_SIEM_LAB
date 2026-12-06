#!/bin/bash

# SOC/SIEM Detection Lab
# Security evidence sanitization script
# Supported experiments: 01, 02, and 04
# Dependency: jq

set -euo pipefail

# Verify arguments
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <experiment_id> <input_json>" >&2
    exit 1
fi

experiment="$1"
input="$2"

# Verify jq is installed
if ! command -v jq >/dev/null 2>&1; then
    echo "Error: jq is not installed." >&2
    exit 1
fi

# Verify input file exists
if [ ! -f "$input" ]; then
    echo "Error: Input file not found." >&2
    exit 1
fi

case "$experiment" in

    # Windows Local Account Discovery
    # Benign Windows Process Execution
    01|04)
        jq -e -s '
            if length != 1 then
                error("Expected exactly one alert")
            else
                .[0]
            end |
            if .data.win.system.eventID != "1" then
                error("Expected Sysmon Event ID 1")
            else
                {
                    event_id: .data.win.system.eventID,
                    utcTime: .data.win.eventdata.utcTime,
                    image: .data.win.eventdata.image,
                    commandLine: .data.win.eventdata.commandLine,
                    parentImage: .data.win.eventdata.parentImage,
                    parentCommandLine: .data.win.eventdata.parentCommandLine
                }
            end
        ' "$input"
        ;;

    # Windows Local Account Creation
    02)
        jq -e -s '
            if length != 1 then
                error("Expected exactly one alert")
            else
                .[0]
            end |
            if .data.win.system.eventID != "4720" then
                error("Expected Windows Event ID 4720")
            else
                {
                    event_id: .data.win.system.eventID,
                    targetUserName: .data.win.eventdata.targetUserName,
                    subjectUserName: .data.win.eventdata.subjectUserName,
                    primaryGroupId: .data.win.eventdata.primaryGroupId,
                    newUacValue: .data.win.eventdata.newUacValue,
                    userAccountControl: .data.win.eventdata.userAccountControl
                }
            end
        ' "$input"
        ;;

    *)
        echo "Error: Unsupported experiment." >&2
        echo "Supported experiments: 01, 02, 04" >&2
        exit 1
        ;;
esac
