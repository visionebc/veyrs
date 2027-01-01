---
title: Contributing
purpose: State the rules a change to VEYRS must meet before it is merged or released.
scope: Ground rules (the coding conventions included), security-sensitive changes, compliance-framework content rules, commit messages and the review checklist; setup and how-to-extend are in Development, how to test in the Testing guide, and the release steps in the release process.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/test.sh, backend/veyrs/data/frameworks.py, backend/veyrs/services/ai/guardrails.py, backend/veyrs/services/search.py]
related: [DEVELOPMENT.md, TESTING_GUIDE.md, THREAT_MODEL.md, testing/strategy.md, testing/known-issues.md]
---

# Contributing

## Before you start

Read [Development](DEVELOPMENT.md), especially "Traps this codebase has
already hit". Most of them are subtle, and all of them shipped once. To add a
route, table, setting, CLI command, console screen or integration, use the
["Adding a module, feature, component or integration"](DEVELOPMENT.md#adding-a-module-feature-component-or-integration)
table there.

## Ground rules

**The tests around your change must be green.** Run the test files for the code
you changed; run the full suite when someone explicitly asks for it. See
[Testing guide](TESTING_GUIDE.md).

```bash
./scripts/test.sh tests/test_phase6_ai.py   # targeted, the default
./scripts/test.sh                           # the full suite, on request
```

**New behaviour needs a test that would fail without it.** A test that passes
before and after your change is documentation, not verification.

**Name tests after the guarantee, and assert behaviour, not implementation.**
`test_confidential_data_cannot_reach_an_external_provider` or
`test_absent_findings_are_stale_candidates_not_closures` tells a reviewer what
breaks. `test_gateway_2` or `test_import_works` does not.

**Comment the why, never the what.** `# increment counter` is noise. `# anthropic
BEFORE openai: sk-ant-... also satisfies the generic sk- rule, and the audit
record must name the precise vendor` (`backend/veyrs/services/ai/guardrails.py:36`)
is the comment that saves the next person an hour. If a line looks wrong but is
right, say why it is right. If a rule exists because of an incident, name the
incident.

**Every guardrail gets a test that proves it bites.** A rate limiter with no
429 test is a rate limiter you hope works.

**Degrade, do not fail.** External dependency unavailable? Return computed data
and label it degraded. This applies to AI providers, Redis, the intelligence
feeds and the semantic-search backend (an interface only today; a vector store
such as Qdrant is Planned, `services/search.py`).

## Security-sensitive changes

Anything touching authentication, authorization, tenancy, the AI gateway or the
importers needs, in the pull request:

1. Which threat in [Threat Model](THREAT_MODEL.md) it affects
2. The test that proves the control still bites
3. An explicit statement of any new residual risk

**Never weaken a default to make a test pass.** If the test fights the default,
either the default is wrong (change it deliberately, and say so) or the test is
wrong.

## Adding a compliance framework

Read the header of `backend/veyrs/data/frameworks.py` first. Non-negotiable:

- Never reproduce normative text from a copyrighted standard
- Always set `source_url`, `licence_note` and `official_control_count`
- `is_partial` is **derived**, never hand-set to false
- VEYRS commentary goes in `veyrs_guidance`, clearly attributed to us
- Crosswalks are editorial and are labelled as such

Inventing a regulatory requirement to complete a catalogue is the one thing that
would make this module worse than useless (`backend/veyrs/data/frameworks.py:6-7`).

## Commit messages

Say what changed and **why**, especially when the why is a bug you found:

```
Phase 8: scanner importers + ITSM connectors

- One normalizer for every vendor, with two rules it will not bend: a record
  whose asset cannot be identified is REJECTED with a reason (never attached to
  a plausible neighbour), and a finding absent from an export is a stale
  CANDIDATE, not a closure -- an offline host is not a remediated host.
```

## Review checklist

- [ ] Targeted tests green (full suite when requested)
- [ ] New routes carry `require(...)` and appear in the list-endpoint walk
- [ ] No credential field in any response schema
- [ ] Errors do not echo submitted values
- [ ] Tenant scoping is applied by VEYRS code, never taken from input
- [ ] External calls degrade rather than 500
- [ ] Comments explain why
- [ ] Documentation updated if behaviour changed

## Release quality

There is no CI configuration in the repository, so the release checks are run by hand. The steps (version in `pyproject.toml` and `Settings.version`, the CHANGELOG entry, the guard files, `scripts/ci.sh`, signing and publication) are the [release process](operations/release.md). Before calling a release verified, check the skip count of the run: signing, updater and harness tests skip when their tools, root or a git checkout are missing ([known issues](testing/known-issues.md#skips-and-conditional-tests)).
