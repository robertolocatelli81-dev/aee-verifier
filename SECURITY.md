# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** via GitHub's
"Report a vulnerability" (Security tab → Advisories) on this repository.
If that is unavailable, open an issue *asking for a private contact channel*
without disclosing details.

- You will receive an acknowledgement as soon as reasonably possible
  (best effort — this is an independently maintained open-source project,
  not a staffed security team; no SLA is promised).
- Coordinated disclosure is preferred: please allow a reasonable window
  for a fix before publishing details.
- Verified fixes are released with a changelog entry crediting the
  reporter (unless anonymity is requested).

## Supported versions

Only the **latest tagged release** receives security fixes.

## The owner name in older source archives

The source archives (`.tar.gz`) of some releases were built on the author's machine and record the name of the
local account as the owner of every file in their tar headers (`uname` and `gname`). They hold no key, token or
password; of the machine they record that name, the numeric ids 1000 and the times of the files. The files inside
are those of the tag plus the metadata the build adds. They stay as they were published:
replacing them would change hashes that users may have pinned, and PyPI does not allow a published file to be
replaced. Counted on 29 November 2026 by reading the tar headers of every `.tar.gz` attached to a GitHub release
and of every sdist on PyPI:

- GitHub releases: 0.2.0, 0.2.1.
- PyPI: 0.2.0, 0.2.1.

Wheels are zip files and carry no owner name.
