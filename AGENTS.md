# AGENTS.md
# secretd — Autonomous Coding Agent Instructions

> **Start here:** read [`GOALS.md`](GOALS.md) to see what is already
> implemented and what remains, then implement and extend the requirements in
> [`REQUIREMENTS.md`](REQUIREMENTS.md) following [`DESIGN.md`](DESIGN.md).

## 1. Project Identity

You are working on **secretd**, a secure password and secret management daemon written in Rust.

The project provides:

- Encrypted persistent secret vault.
- Hierarchical cryptographic key management.
- Multiple independent authentication profiles.
- Master-key-based recovery.
- Session-level locking and unlocking.
- Pluggable authentication providers.
- Secure Unix domain socket communication.
- CLI-based management.

This is a security-sensitive system.

Correctness, security and architectural consistency take precedence over implementation speed, code brevity or convenience.

---

## 2. Mandatory Documentation

Before making any changes, read and understand the following project documents:

1. `README.md` — Project overview, setup and usage.
2. `REQUIREMENTS.md` — Authoritative product and system requirements.
3. `DESIGN.md` — Authoritative technical architecture and design.
4. `AGENTS.md` — Development instructions and constraints.
5. `WORKFLOW.md` — Canonical day-to-day development workflow.
6. `GOALS.md` — Canonical goal register and achieved/remaining status. **Read
   this before studying the source tree to learn what is already implemented.**
   All future goals must be recorded here.
7. `IMPLEMENTATION_PLAN.md` — Implementation phases and tasks, when available.
   Once present, it supersedes `GOALS.md` for task sequencing.

If additional module-specific instructions exist in nested `AGENTS.md` files, follow those instructions for the relevant directories.

### Documentation Authority

Use the following authority order:

1. `REQUIREMENTS.md` and explicitly approved project requirements.
2. `DESIGN.md` — Architectural decisions.
3. `IMPLEMENTATION_PLAN.md` — Approved implementation sequence.
4. `GOALS.md` — Current goal status and future goal register.
5. `WORKFLOW.md` — Required development process.
6. `README.md` — Project description and usage.
7. Source code — Current implementation.

Existing source code must not be assumed to represent the intended architecture.

When documentation conflicts, do not silently choose one interpretation. Identify the conflict and request clarification or document a proposed resolution.

---

## 3. Architectural Principles

All implementations must preserve these principles.

### 3.1 Separation of Responsibilities

Keep the following subsystems independent:

- Cryptographic subsystem.
- Vault subsystem.
- Authentication subsystem.
- Daemon/session subsystem.
- IPC subsystem.
- CLI subsystem.

Authentication providers must not implement vault encryption.

Vault storage must not depend on specific authentication methods.

The cryptographic subsystem must not depend on CLI or daemon implementation details.

### 3.2 Key Hierarchy

Preserve the established key hierarchy:

- MASTERKEYS
- Master KEK
- INTERNALMASTERKEY (IMK)
- VEK
- Profile KEKs
- Additional DEKs/KEKs where required

Do not derive IMK or VEK directly from user passwords.

Use cryptographically secure random generation for internal keys.

### 3.3 Independent Authentication Profiles

This is a fundamental architectural invariant.

Every enabled authentication profile must independently recover the same IMK.

Multiple profiles must operate using OR logic.

Multiple authentication factors within a profile must operate using AND logic by default.

Adding, modifying or removing a profile must not invalidate other profiles.

Changing authentication credentials must not require re-encrypting vault entries.

MASTERKEYS must remain an independent recovery mechanism.

Never introduce an implementation that violates these invariants for convenience.

### 3.4 Encryption Independence

Vault encryption must remain independent of authentication mechanisms.

Changing passwords, fingerprints, Bluetooth devices or hardware authentication credentials must not require re-encrypting the actual vault entries.

Only the affected key-wrapping material should need modification.

---

## 4. Security Rules

Security requirements are mandatory.

### 4.1 Cryptography

- Never implement cryptographic primitives manually.
- Use established and maintained cryptographic libraries.
- Use authenticated encryption.
- Use secure random number generation.
- Use appropriate KDFs.
- Validate all cryptographic parameters.
- Authenticate security-sensitive metadata.
- Never reuse nonces where the selected algorithm prohibits it.
- Never weaken cryptographic parameters merely to improve performance without an approved security review.

### 4.2 Secret Handling

- Never log passwords, keys or decrypted secrets.
- Never persist plaintext passwords.
- Never expose passwords through command-line arguments.
- Minimize plaintext lifetime.
- Zeroize sensitive temporary buffers.
- Use protected memory where practical.
- Avoid unnecessary copies of secrets.
- Do not expose secret values through error messages or debug formatting.

Use suitable Rust facilities such as `zeroize` and `secrecy` where appropriate.

Remember that ordinary Rust ownership and dropping do not automatically guarantee secure memory erasure.

### 4.3 Authentication

- Never treat fingerprint data as encryption key material.
- Never treat Bluetooth proximity alone as authentication.
- Use cryptographic challenge-response for external devices.
- Protect against replay attacks.
- Validate authentication provider results.
- Implement authentication failure handling.
- Prevent accidental deletion of the final recovery mechanism.

### 4.4 IPC

- Validate all client requests.
- Enforce socket permissions.
- Verify client peer credentials.
- Apply message size limits.
- Avoid exposing secrets through IPC diagnostics.
- Separate authentication from authorization.

---

## 5. Rust Development Standards

### 5.1 Current Rust Ecosystem

Use current, maintained and stable Rust libraries and APIs.

Before adding or replacing dependencies:

1. Check the latest stable release.
2. Verify maintenance status.
3. Check security advisories.
4. Review official documentation.
5. Verify compatibility with the project's Rust toolchain.
6. Avoid deprecated APIs.

Do not rely on remembered crate APIs or outdated examples.

### 5.2 Dependency Management

- Prefer established libraries.
- Avoid unnecessary dependencies.
- Do not introduce duplicate functionality.
- Explain the purpose of new dependencies.
- Keep `Cargo.toml` organized.
- Commit compatible `Cargo.lock` changes where appropriate.
- Do not arbitrarily upgrade unrelated dependencies.

### 5.3 Code Quality

- Use idiomatic Rust.
- Prefer explicit types and error handling.
- Avoid unnecessary `unwrap()` and `expect()`.
- Avoid unnecessary `unsafe`.
- Document security-sensitive operations.
- Keep functions focused.
- Avoid unnecessary global mutable state.
- Avoid circular module dependencies.

### 5.4 Asynchronous Programming

Use Tokio for asynchronous daemon and IPC operations.

Do not mix synchronous and asynchronous socket APIs accidentally.

Avoid blocking the Tokio runtime with expensive operations.

Password KDF operations should run through an appropriate blocking execution mechanism with bounded concurrency.

---

## 6. Repository and Module Management

Follow the architecture defined in `DESIGN.md`.

Do not introduce arbitrary module structures without justification.

Maintain separation between:

- `crypto/`
- `vault/`
- `auth/`
- `daemon/`
- `ipc/`
- `cli/`

Module responsibilities must remain clear.

Do not move security-sensitive logic into unrelated modules merely to simplify implementation.

Before introducing a new module:

1. Identify its responsibility.
2. Identify its dependencies.
3. Check for existing functionality.
4. Ensure it does not create circular dependencies.

---

## 7. Implementation Workflow

The canonical day-to-day workflow is defined in [`WORKFLOW.md`](WORKFLOW.md).
Follow it for every feature request. In summary:

1. **Document first.** Update `REQUIREMENTS.md` and `DESIGN.md`, and add the
   new unfinished goal(s) to `GOALS.md`, before writing code.
2. **Select** the relevant incomplete goal(s) from `GOALS.md`.
3. **Branch** from `agent/master` using a descriptive name (for example
   `feature/G28-fingerprint-provider`).
4. **Implement** the goal(s) with tests.
5. **Validate** with the checks below.
6. **Update** `GOALS.md` status/implementation details and any affected docs.
7. **Commit and push** the branch.
8. **Merge** into `agent/master` only if authorized; otherwise ask the user to
   review and merge.

Do not implement a feature without first recording its requirement, design, and
goal. Work incrementally; do not attempt to implement the entire project in one
large change.

Within the branch, for every task:

### Step 1 — Understand

- Read relevant documentation.
- Inspect existing source code.
- Identify existing reusable functionality.
- Identify dependencies and affected modules.

### Step 2 — Plan

- Define the intended changes.
- Identify affected interfaces.
- Identify security implications.
- Identify migration requirements.
- Identify tests.

### Step 3 — Implement

- Make focused changes.
- Preserve existing functionality unless replacement is intentional.
- Follow module boundaries.
- Avoid unrelated refactoring.

### Step 4 — Validate

Run the applicable checks:

```bash
cargo fmt --check
cargo check
cargo clippy --all-targets --all-features
cargo test
```

Run additional security and integration tests where applicable.

Do not claim a test passed unless it was actually executed successfully.

### Step 5 — Review

Review the changes for:

- Architectural consistency.
- Cryptographic correctness.
- Secret exposure.
- Error handling.
- Resource management.
- Concurrency issues.
- Regression risks.

### Step 6 — Report

Summarize:

1. What was implemented.
2. Files changed.
3. Architectural decisions.
4. Dependencies added or modified.
5. Tests executed and their results.
6. Known limitations.
7. Remaining work.

---

## 8. Cryptographic Change Control

Changes affecting the following require explicit architectural review:

- Key hierarchy.
- IMK lifecycle.
- VEK lifecycle.
- KEK derivation.
- Authentication profile wrapping.
- Multi-factor key combination.
- Key rotation.
- Encryption algorithms.
- Vault file format.
- Master recovery mechanism.

Do not silently change these designs.

If an implementation problem requires a different cryptographic construction:

1. Explain the problem.
2. Explain the proposed alternative.
3. Describe its security implications.
4. Identify migration requirements.
5. Obtain approval before implementing the change.

Never invent a custom cryptographic construction to bypass an implementation difficulty.

---

## 9. Testing Requirements

Tests are mandatory, particularly for security-sensitive functionality.

### 9.1 Cryptographic Tests

Test:

- Key generation.
- Key derivation.
- Encryption/decryption.
- Key wrapping/unwrapping.
- Invalid keys.
- Invalid ciphertext.
- Authentication tag validation.
- Nonce handling.
- Secret-sharing reconstruction.

### 9.2 Authentication Tests

Test:

- Successful authentication.
- Failed authentication.
- Multiple independent profiles.
- AND authentication.
- OR authentication.
- Profile addition.
- Profile deletion.
- Profile revocation.
- Credential replacement.
- Recovery through MASTERKEYS.

### 9.3 Vault Tests

Test:

- Initialization.
- Persistence.
- Loading.
- Entry creation.
- Entry modification.
- Entry deletion.
- Backup.
- Restoration.
- Corruption detection.

### 9.4 Security Invariant Tests

Always verify:

1. Every valid profile recovers the same IMK.
2. Removing one profile does not invalidate other profiles.
3. Profile password changes do not require entry re-encryption.
4. MASTERKEYS remain a valid recovery mechanism.
5. Locked vaults cannot serve secret retrieval requests.
6. Invalid authentication cannot unlock the vault.
7. Tampered encrypted data cannot be silently accepted.

---

## 10. Prohibited Practices

The following practices are prohibited:

- Storing plaintext passwords in persistent files.
- Hardcoding cryptographic keys.
- Deriving IMK directly from user passwords.
- Using weak or obsolete cryptographic algorithms.
- Implementing custom encryption algorithms.
- Using raw fingerprint data as encryption keys.
- Trusting Bluetooth presence without cryptographic authentication.
- Logging secret values.
- Ignoring authentication failures.
- Removing recovery mechanisms without validation.
- Silently changing vault formats.
- Making incompatible protocol changes without versioning.
- Using deprecated APIs when maintained alternatives exist.
- Suppressing compiler warnings to hide implementation problems.
- Marking incomplete security features as implemented.
- Claiming security properties that have not been verified.

---

## 11. Existing Code and Refactoring Policy

The existing `secretd` implementation may contain earlier architectural experiments.

Do not assume that existing code must be retained.

For every existing component:

1. Evaluate its architectural suitability.
2. Evaluate its security properties.
3. Evaluate its compatibility with current Rust APIs.
4. Retain it if appropriate.
5. Refactor it if necessary.
6. Replace it if it conflicts with the approved design.

Avoid preserving poor architectural decisions merely to minimize code changes.

However, do not discard useful working infrastructure without justification.

---

## 12. Documentation Maintenance

Keep documentation synchronized with implementation.

Update relevant documentation when:

- An architectural decision changes.
- A public interface changes.
- A module responsibility changes.
- A dependency is introduced.
- A persistent format changes.
- An implementation phase is completed.
- A security limitation is discovered.

Do not claim that a feature is implemented merely because its interface or data structure exists.

Clearly distinguish:

- Planned.
- In progress.
- Implemented.
- Tested.
- Security reviewed.

---

## 13. Autonomous Agent Behaviour

When operating autonomously:

- Follow [`WORKFLOW.md`](WORKFLOW.md) for every feature request: record the
  requirement, design, and unfinished goal before implementing.
- Implement feature work on a branch created from `agent/master`, then commit
  and push that branch.
- Merge into `agent/master` only when explicitly authorized; otherwise ask the
  user to review and merge.
- Follow `IMPLEMENTATION_PLAN.md` in its defined sequence.
- Work only on the assigned task unless explicitly authorized to expand scope.
- Do not skip foundational phases.
- Do not independently redesign approved architecture.
- Do not introduce speculative features.
- Do not create unnecessary abstractions.
- Do not silently change requirements.
- Do not conceal incomplete work.
- Do not mark a task complete without its acceptance tests.

If requirements are ambiguous, identify the ambiguity before making security-sensitive assumptions.

If a blocker is encountered, report the blocker and propose alternatives rather than implementing an unreviewed workaround.

When possible, complete a coherent, testable unit of work before stopping.

---

## 14. Definition of Done

A task is complete only when:

- Its implementation matches the approved design.
- Relevant tests have been added.
- Applicable tests pass.
- Formatting and linting have been checked.
- Security implications have been reviewed.
- Documentation has been updated where necessary.
- No known architectural invariant has been violated.
- Remaining limitations have been documented.

---

## 15. Final Directive

The central objective of `secretd` is:

**One encrypted vault, one stable internal key hierarchy, multiple independent authentication paths.**

Every implementation decision must preserve this objective.

Security and architectural correctness take precedence over convenience, speed and premature optimization.

When uncertain, prefer the simplest well-understood design that preserves the established security invariants.

Never sacrifice the cryptographic architecture merely to make an implementation easier.
