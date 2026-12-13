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

## Scope

In scope: this repository's code and configuration: the service in `host/`,
the `Dockerfile`, `deploy/` and the CI workflow. For example: a way to log in
without a valid password, to read another user's history, to make the service
keep any part of an uploaded file, to make it or the tools it runs open a
network connection, or to escape the child process's limits.

Out of scope, and best reported where they live:

- the pkic/cbom tools (<https://github.com/pkic/cbom>), which this service
  runs unchanged;
- the base image and Python itself;
- a deployment's reverse proxy, TLS and host.

Please do not test against a running instance you were not invited to.
