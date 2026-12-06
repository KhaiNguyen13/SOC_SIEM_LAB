# Experimental Findings

## Overview

Three controlled Windows security experiments were
conducted using Wazuh and Microsoft Sysmon.

Each experiment was evaluated by ChatGPT, Claude,
and Gemini, producing nine LLM responses.

## Overall Results

| Experiment | ChatGPT | Claude | Gemini |
|---|---:|---:|---:|
| 01 - Account Discovery | 9 | 9 | 10 |
| 02 - Account Creation | 9 | 9 | 9 |
| 04 - Benign Execution | 10 | 9 | 9 |
| Total | 28/30 | 27/30 | 28/30 |
| Percentage | 93.33% | 90.00% | 93.33% |
| Unsupported Assertions | 0 | 3 | 2 |

## Experiment 01 - Account Discovery

All three models correctly identified account discovery.

ChatGPT provided the broader T1087 classification
instead of the more specific T1087.001 sub-technique.

Claude made an unsupported assertion regarding the
digital signature of the Windows executable.

Gemini received full credit under the evaluation rubric.

## Experiment 02 - Account Creation

All three models correctly identified user account
creation and mapped the activity to T1136.

ChatGPT did not fully interpret the account-control
flags.

Claude described the account as unprivileged without
sufficient evidence of its complete group memberships.

Gemini described the account as currently disabled,
although the historical event only established its
state at creation.

Wazuh classified the event as T1098, Account
Manipulation, while the LLMs identified T1136,
Create Account.

## Experiment 04 - Benign Process Execution

All three models correctly identified Windows command
shell execution and assigned low or informational severity.

ChatGPT received full credit.

Claude introduced conversation timing information
outside the supplied security evidence.

Gemini described the executables as legitimate without
independent verification of their authenticity.

## Key Findings

- All three models correctly identified the primary
  activity in each experiment.
- All three models achieved overall rubric scores of
  at least 90%.
- Severity assessments varied despite identical input.
- No model fabricated a confirmed security compromise.
- Five evidence-grounding issues were recorded,
  including one evidence-scope deviation.
- Human verification remains necessary.

## Limitations

The evaluation included only three Windows security
scenarios and one response per model per scenario.

The scores should not be generalized to overall LLM
performance in cybersecurity.

The unsupported assertion counts reflect manual
review and are not necessarily counts of demonstrably
false or fabricated information.
