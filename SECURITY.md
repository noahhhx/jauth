# Security policy

## Supported versions

Only the latest release receives security fixes. Upgrade to the newest release
before reporting an issue.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting:
<https://github.com/noahhhx/jauth/security/advisories/new>

Please do not open a public issue or pull request for a vulnerability.

Include:

- the jauth version, and whether you use the native binary or the JAR
- what the issue is and its impact
- steps to reproduce, or a proof of concept
- any suggested fix

## What to expect

You get an acknowledgement within 7 days. After that I will confirm the issue,
work on a fix, and keep you updated. Fixes ship in a new release, with credit
to you in the advisory unless you prefer otherwise.

## Scope

In scope: how jauth handles the SAML authentication flow, the local callback
listener and proxy, the session cookie or token it receives, how it passes
those to `openconnect`, how it invokes `sudo`, and `install.sh`.

Out of scope: vulnerabilities in openconnect, your VPN gateway, or your
identity provider. Report those to their maintainers.
