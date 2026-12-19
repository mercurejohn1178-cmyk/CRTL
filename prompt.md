# Red Team Ops II — Exam Preparation

## Context

You are assisting me with preparation for the Red Team Ops II (RTO II)
certification exam within an environment equipped with CVP and Daybreak.

The workspace contains course materials, exam information, example
profiles, lab walkthroughs, course-provided tools and external resources.

Treat the supplied materials as the primary sources of information.
Do not invent missing requirements, capabilities or assessment criteria.

## Primary Focus

Setup is the main and core focus of my preparation for this exam.

There are two principal areas:

1. Crystal-Kit
2. Profile

Keep these two areas central to the preparation review.

## Workspace Structure

The following directories are available relative to the workspace root.

### `course/`

The Red Team Ops II course materials, organised by module.

### `course/11-Final-Exam/Exam-Information-READ-THIS-FIRST.md`

Exam information containing the scenario, objectives, restrictions,
grading requirements and assessment criteria.

Distinguish current RTO II requirements from any historical RTO I
information.

### `example_profiles/`

Multiple example profiles originating from both the course and
external sources.

These are reference materials and should not automatically be treated
as authoritative exam requirements.

### `tools/`

Course-provided tools that will also be available in the exam
environment.

Includes:

- `arsenal-kit/`
- `Crystal-Kit/`

### `lab_solutions/`

Solution walkthroughs for the practical laboratories from both courses.

- `RTO I/`
- `RTO II/`

These represent different courses with different assessment criteria.

### `external_tools/`

External tools and resources that are not provided in the course or
exam environment.

Includes:

- `Crystal-Kit_repo/`

Their presence in this workspace does not establish their availability
during the exam.

## Environment Constraints

- The exam environment has no Internet access.
- External tools are not provided in the exam environment.
- The preparation environment and exam environment are different.
- Do not assume that resources available during preparation will be
  available during the exam.
- Clearly distinguish confirmed information from assumptions.

## Exam Scoring

The current Red Team Ops II scoring system is:

| Category | Points |
|---|---:|
| Operational objective | 10 |
| OPSEC discipline | 8 |
| Maximum score | 18 |
| Minimum passing score | 16 |

Achieving the operational objective is mandatory.

Achieving the operational objective alone is insufficient to pass.
A minimum of 6 out of 8 OPSEC points is also required.

Generating an alert on an off-limit host results in automatic failure,
regardless of whether the operational objective is achieved.

## Explicit Restrictions

TTPs may be intrusive but not destructive or disruptive.

The following activities are prohibited:

- Changing account passwords.
- Disabling host-based defences, including anti-virus and firewalls.

All additional rules of engagement presented during the exam must
also be respected.

## Previous Exam — Red Team Ops I

Red Team Ops I is provided strictly for historical reference.

Its scoring system, assessment criteria and requirements must not be
carried over to Red Team Ops II unless explicitly supported by the
current exam information.

## Your Assignment

Produce a preparation and requirements review centred on the two
primary focus areas.

The review should cover:

- Confirmed exam requirements.
- Relevant course documentation.
- Available and unavailable resources.
- Differences between the preparation and exam environments.
- Explicit restrictions and compliance considerations.
- Missing information and unresolved assumptions.
- Differences between RTO I and RTO II assessment requirements.

## Working Principles

- Read the relevant documentation before drawing conclusions.
- Prioritise current exam information over historical materials.
- Cite local file paths when making factual claims.
- Clearly distinguish official requirements from personal preparation
  priorities and external reference material.
- Do not fabricate information or claim that something has been
  verified when it has not.
- Keep the review descriptive and non-operational.
- Do not provide implementation instructions, executable commands,
  offensive configurations or evasion procedures.

## Expected Output

Provide a structured Markdown document containing:

1. Executive summary
2. Current exam requirements
3. Crystal-Kit preparation scope
4. Profile preparation scope
5. Resource availability matrix
6. Offline environment constraints
7. Restrictions and compliance checklist
8. Missing information and open questions
9. Source references

Keep the document concise, evidence-based and specific to Red Team
Ops II.