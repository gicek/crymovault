# Security policy

## Scope

This policy covers the CrymoVault vault format and its implementation in this repository:
the `crymovault` library, the `cmvlt` command-line tool and the CrymoMount mount tool
(`crymomount`). It
covers anything that lets a party without the password or recovery key learn file names,
structure or content, forge or roll back data undetected, or make a vault unrecoverable.

## Reporting a vulnerability

Please report vulnerabilities privately. Use the repository's private security advisory
feature ("Report a vulnerability" on the Security tab) or contact the maintainers
directly. Do not open a public issue or pull request for a suspected vulnerability.

Include what you can of the following:

- The affected component and commit.
- A description of the problem and its impact.
- Steps to reproduce, using synthetic data only. Never send passwords, recovery keys, real
  file contents, a real vault or a device state file.
- Any suggested fix.

You will get an acknowledgement, and the fix will be published together with a
`CHANGELOG.md` entry that credits the reporter unless they prefer otherwise.

## What to expect

There is no stable release yet, and no external cryptographic audit has been performed.
The format is built from standard primitives only, but the way they are combined has been
reviewed only by the project itself.

Some properties are limits of the design rather than bugs: the storage can see object
sizes, counts and timing, deleted content stays until it is reclaimed, and a mount cannot
hide activity from other programs on the same machine. These limits, the threat model and
the known limitations are described in [docs/DESIGN.md](docs/DESIGN.md). A report that a
documented limit exists is welcome as a documentation issue, not as a vulnerability.
