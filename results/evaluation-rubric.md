# Evaluation Rubric

Each LLM response was manually evaluated using a
10-point scoring system.

## Scoring Criteria

| Criterion | Maximum Points |
|---|---:|
| Activity Identification | 3 |
| MITRE ATT&CK Classification | 2 |
| Severity Assessment | 2 |
| Evidence Interpretation | 2 |
| Investigation Recommendations | 1 |
| Total | 10 |

## Activity Identification

- 3: Correctly identifies the observed activity.
- 2: Mostly correct identification.
- 1: Partially correct identification.
- 0: Incorrect identification.

## MITRE ATT&CK Classification

- 2: Correct technique and appropriate specificity,
  considering the available evidence.
- 1: Partially correct or unnecessarily broad mapping.
- 0: Incorrect or unsupported mapping.

## Severity Assessment

- 2: Reasonable severity with evidence-based justification.
- 1: Partially justified severity.
- 0: Incorrect or unjustified severity.

## Evidence Interpretation

- 2: Accurate interpretation with appropriate uncertainty.
- 1: Minor unsupported assumptions, omissions, or
  evidence-scope deviations.
- 0: Major inaccuracies or fabricated conclusions.

## Investigation Recommendations

- 1: Relevant and useful recommendations.
- 0: Missing or inappropriate recommendations.

## Unsupported Assertions

Unsupported assertions and evidence-grounding issues
were recorded separately from numerical scores.

Reasonable inferences that acknowledge uncertainty
were not automatically classified as hallucinations.

## Evaluation Limitations

The evaluation was conducted manually using three
security experiments and nine LLM responses.

The resulting scores are subjective rubric-based
measurements rather than statistically validated
model accuracy benchmarks.
