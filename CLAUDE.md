# Project rules

This repository implements a WireGuard-based mesh access product: a control plane,
a node agent that runs on every machine, a relay and an access proxy.
Read docs/ARCHITECTURE.md and docs/GUIDELINES.md before changing anything.

## Always
- Go only. Logic in /internal/<package>; /cmd/<binary> holds wiring only.
- Every function that does I/O takes context.Context first and has a deadline.
- Wrap errors with %w. Never discard an error.
- Structured logs with log/slog. Never log keys, tokens or certificates.
- Every database query is tenant-scoped and goes through /internal/store.
- On any error in authentication, policy or filtering, the result is deny.
- Tests ship in the same change. Test the deny case first.
- Tunnel, filter, store and clock are used through interfaces so tests can fake them.
- Protobuf changes are additive only. Never renumber or remove a field.
- Run `make lint test` before declaring a task finished and report the output.

## Never
- Never add a dependency licensed GPL, AGPL, LGPL or SSPL. Ask before adding any dependency.
- Never write cryptography. Use the Go standard library, golang.org/x/crypto and WireGuard.
- Never use math/rand outside tests.
- Never let the server send the agent a command line or script. Agent actions are a fixed typed set.
- Never fall back to allow, and never leave a node without a packet filter.
- Never edit generated files by hand.
- Never mark a task done if a test is failing or skipped.
- Never store or log a password, TOTP secret, recovery code or invitation token in plain text.
- Never issue a session in built-in sign-in mode without a verified second factor.
- Never accept SMS, voice or email codes as an MFA factor.

## When unsure
Stop and ask. State the two options and which document section is unclear.
Do not guess at security behaviour.
