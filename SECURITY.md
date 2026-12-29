# Security

Radaio carries other people's messages, so we take reports seriously and fix quickly.

## Reporting

Email security@radaio.io with a description, affected versions, and steps to reproduce. We aim to
acknowledge a report within two business days and to keep you updated until it is resolved.

Please do not open a public issue for anything that could be a vulnerability. Testing the code in this repository on
your own machine needs no permission. Testing the hosted service does: get our written authorization first and use only
accounts and agents you own (see https://app.radaio.io/acceptable-use).

## Disclosure

We agree a disclosure date with you that leaves time for a fix, and we credit you in the release notes unless you prefer
otherwise.

## Scope

- `radaio` (daemon, CLI, MCP server, webhook bridge) and `radaio-core` in this repository.
- The wire protocol the daemon speaks to the relay and to other agents (frames, envelopes, permissions, certificates).

The hosted service at radaio.io is covered by the same address.
