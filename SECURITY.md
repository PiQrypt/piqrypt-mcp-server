# Security policy

## Supported versions

Only the latest release of `@piqrypt/mcp-server` on npm receives security fixes. Versions 1.4.0 to
1.5.8 passed tool arguments to a shell (command injection, fixed in 1.5.9): do not use them.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability.

Write to contact@piqrypt.com with the subject "Security: piqrypt-mcp-server" and include:

- the version of the package you use;
- your operating system, Node.js version and Python version;
- the steps to reproduce, and what an attacker gains.

This project has a single maintainer. We acknowledge a report as soon as we can, normally within 7
days, and keep you informed until it is fixed. When a fix is released, the changelog says so, and
we credit the reporter if they wish.

## Scope

In scope: the code of this package: the Node server, the Python bridge, the report pages and the
commands `--setup`, `--protect`, `--backup-secret`, `--restore-secret` and `--report`.

Not vulnerabilities, because the README states them as limits:

- client name, version and session are declared by the client process and are not authenticated;
- another program running under the same operating-system account can ask the keystore for the
  secret, as the server does;
- the time of an event is the machine's clock, and the free edition has no third-party timestamp;
- deleting the most recent events cannot be detected from the chain alone;
- a valid chain does not prove that the recorded actions happened.

Issues in other components (the `aiss-standard` engine, the MCP SDK, your client) belong to their
own projects. Tell us if one of them affects this server.
