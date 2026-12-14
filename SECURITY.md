# Security Policy

## Supported versions

Only the latest commit on `main` receives security fixes. This is a personal, publicly
maintained project with no long-term support branches.

| Version | Supported |
| --- | --- |
| 1.x (latest `main`) | yes |
| older commits | no |

## Reporting a vulnerability

Report suspected vulnerabilities privately through this repository's **Security** tab
("Report a vulnerability"), which opens a GitHub private security advisory. Please do not
open a public issue for a vulnerability.

Include the affected commit, steps to reproduce, the impact you believe it has, and any
suggested fix. You should expect an acknowledgement within 7 days.

## In scope

- The code in this repository and its documented command line interface.
- Dependencies declared in this repository.

## Out of scope

- Issues in third-party services or platforms this project reads from or writes to.
- Findings that require a compromised host or physical access to the machine running it.
- Resource-exhaustion denial of service against a local command line tool.

## Handling of data

- Never include live credentials, tokens, or personal data in a report; redact them.
- No bug bounty is offered.
