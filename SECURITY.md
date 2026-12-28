# Security policy

## Reporting a vulnerability

Please report it privately through GitHub: on this repository's **Security**
tab, choose **Report a vulnerability**
(<https://github.com/Quantum-Daemons/cbom-profile-host/security/advisories/new>).
Do not open a public issue for it.

Say what is affected, how to reproduce it, and what it lets someone do. You
will get an answer in the advisory; a fix is made there and published with
the advisory once it is released.

## Supported versions

Only `main`. There are no releases yet.

## Updates of dependencies

Dependabot looks for new versions every week.

- A known vulnerability that can be reached in this service: fixed within 30
  days of its public advisory.
- One that is already being exploited: within 7 days, or the service is taken
  offline until it is fixed.
- Other updates: within 90 days.

## Scope

In scope: this repository's code and configuration: the service in `host/`
(with the payment-notification receiver, `host/webhook.py`, and the
operator's page, `host/admin.py`), the
`Dockerfile`, `deploy/` and the CI workflow. For example: a way to log in
without a valid password, to read another user's history, to make the service
keep any part of an uploaded file, to make it or the tools it runs open a
network connection, or to escape the child process's limits: its network
namespace, its file system confinement (Landlock: the tools may read only the
Python install, the pinned tools and the CycloneDX 2.0 schema they read, and
write only in their own temporary directory, so reaching the users file, the
history, another run's files or the server's process from a tool is in
scope), or its resource limits.

The contact form (`host/contact.py`) takes text from anyone, without a login.
In scope, for example: a way to read, change or delete a message without the
operator's page, to have its text run or shown as markup on either page, to
have text or an address of a sender written to a log, a header or a file name,
to write outside the form's own folder, to get past its limits (64 KB a
message, and a number an hour and a day for all senders together), or to make
the service send anything anywhere. Those limits can be used up by anyone; the
page then names other ways to write to us. That is known: the service records
no address to count by.

The billing pieces are in scope too (`docs/billing.md`): for example a way
to have a run evaluated without it being counted, to use another account's
credits, allowance or API token, to make the ledger or the Idempotency-Key
store hold any part of an upload, its SHA-256 or a finding (beyond what
`docs/billing.md` lists), to make `DELETE /api/history` remove a ledger line,
or to make the payment-notification receiver (`host/webhook.py`) apply a
notification whose signature does not match, apply one twice, or open an
outbound connection. The receiver's secret is read from a file of its own,
which the evaluation container does not mount.

Out of scope, and best reported where they live:

- the pkic/cbom tools (<https://github.com/pkic/cbom>), which this service
  runs unchanged, and the CycloneDX schema files they read;
- the base image and Python itself;
- a deployment's reverse proxy, TLS and host;
- FastSpring itself (the receiver only checks what FastSpring signs).

Please do not test against a running instance you were not invited to.

## The TEA reader

`tea/reader.py` is a command that a user runs on their own machine to fetch
their own CBOM from their own Transparency Exchange API (TEA) endpoint. It is
not part of the service: the service does not import it and the image does
not contain it. It is in scope too: for example, a way to make it connect to
an address its rules refuse, follow a redirect they refuse, fetch plain HTTP
without `--insecure-local-test`, read past its limits, write anywhere but
`--output` (or over an existing file without `--force`), or keep a download
whose checksum does not match.

Its network rules:

- HTTPS only, with the server's certificate and host name verified (Python's
  default TLS context, TLS 1.2 or later). Plain HTTP only with
  `--insecure-local-test http://127.0.0.1:<port>`, for the tests, which then
  allows that one loopback origin and nothing else.
- Every address a host name resolves to must be public: a name that resolves
  to any private, loopback, link-local, multicast, reserved, unspecified,
  shared or otherwise non-global address, or to a cloud metadata address, is
  refused before any connection. IPv4-mapped and NAT64 addresses are judged
  by the IPv4 address inside. The connection goes to an address checked this
  way; the name is not resolved again.
- At most 3 redirects, each to the same scheme and checked like the first
  URL. Proxy settings are not read.
- Limits: 16 MiB for the artifact and 4 MiB for each JSON response (both can
  only be lowered), a timeout for each connect and read, a deadline for the
  whole run, and at most 64 requests.
- What it fetches is parsed as JSON or hashed, never run or evaluated. Text
  from the server is printed with control characters escaped, and the output
  file's name never comes from the server.
- It sends no credentials and no cookies.

It follows the TEA specification at commit
`a338cc06a630fae7ce68538ddb1f52f30f0d722c` of
<https://github.com/CycloneDX/transparency-exchange-api>, a beta; a problem
in the specification itself is best reported there.
