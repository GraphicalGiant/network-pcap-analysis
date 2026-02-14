# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Terminal-Bench style project for creating and evaluating agentic CLI tasks. The goal is to develop challenging, multi-step tasks designed to evaluate advanced language models in controlled Docker environments.

## Task Structure

Each task submission must follow this structure:

```
project-root/
├── docker-compose.yaml
├── Dockerfile
├── run-tests.sh
├── solution.sh
├── task.yaml
└── tests/
    └── test_output.py
```

### Core Components

**task.yaml** - Task definition containing:
- Clear problem statement and instructions
- References to resources needed
- Rules and constraints
- Success criteria
- Task metadata

**Dockerfile** - Runtime environment setup:
- Must be reproducible and lightweight
- Cannot require privileged mode
- Should include all tools, resources, and dependencies with pinned versions

**docker-compose.yaml** - Container orchestration:
- References the base image from Dockerfile
- Defines volumes, networks, environment variables
- Configures mounted resources

**solution.sh** - Reference solution:
- Expert-authored, human-written (minimal LLM assistance)
- Must reliably and deterministically complete the task
- Typically uses Python or Bash

**run-tests.sh** - Test execution script:
- Runs agent within defined environment
- Invokes test cases and validates success criteria
- Must be deterministic and callable from project root
- Produces structured output (logs/JSON)

**tests/test_output.py** - Python test suite:
- Deterministic unit tests checking final environment state
- Validates each major step
- Covers edge cases
- Detects shortcuts or hacky solutions

## Task Requirements

### Difficulty Thresholds
Tasks must achieve these pass rates when tested with frontier models:
- Easy: < 80%
- Medium: < 60%
- Hard: < 40%

### Design Principles
- **Multi-step**: Requires chaining commands, handling intermediate states, reasoning
- **Deterministic**: Produces consistent, repeatable results
- **Testable**: Fully specified with no ambiguity
- **Standalone**: Runs to completion without additional user input
- **No privileged ops**: Must not require root-level privileges
- **CLI-focused**: Designed for command-line execution

### Validation Requirements
- All behavior in tests must be described in task instructions
- All behavior in instructions must be checked in tests
- Test cases need informative docstrings
- Must be difficult for agents to cheat (e.g., can't just edit data files)
- If producing structured data, exact schema must be documented
- External dependencies must have pinned versions

## Testing and Evaluation

Tasks are evaluated using:
- **Codex agent with GPT-5-Codex** (5 runs)
- **Claude Code agent with Sonnet 4.5** (5 runs)

Before submission, run the task locally with powerful models and analyze failures to confirm validity.

## Formatting

Use Ruff for formatting and linting Python code.

## File Organization

- `docs/MASTER_SPEC.md` - Complete project specification and contributor guide
- `tasks/` - Directory for task submissions (create as needed)
