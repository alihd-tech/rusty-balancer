# Security policy

The Rusty Balancer maintainers welcome responsible reports of security vulnerabilities.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature for this repository when it is enabled. Otherwise, contact a repository maintainer privately through GitHub. Do not open a public issue or pull request containing exploit details.

Include, where possible:

- The affected commit or version.
- A concise description of the security impact.
- Reproduction steps or a minimal proof of concept.
- Relevant configuration and environment details with secrets removed.
- Any suggested mitigation.

Do not include credentials, private keys, bearer tokens, personal data, or live infrastructure secrets in a report unless a secure channel has been explicitly agreed.

## Scope and assumptions

Security reports may concern request parsing, routing, upstream selection, TLS, transport forwarding, management authorization, resource exhaustion, cache behavior, static-file access, or dependency vulnerabilities.

The project assumes trusted local configuration and administrators, intentional upstream destinations, public-only static roots, a protected loopback management listener, and restrictive ACLs for non-loopback UDP services. See [Security and operational hardening](docs/security.md) for the documented boundaries and known gaps.

## Response expectations

The project is independently maintained and does not currently publish a guaranteed response-time SLA. Reports will be assessed as maintainer capacity permits. Please allow maintainers reasonable time to investigate before public disclosure.

After a fix is available, coordinate disclosure timing with the maintainers and provide only the information needed for users to understand impact and remediation.
