# Dashboard wireframes

Low-fidelity wireframes for the read-only dashboard at `https://app.getfray.dev`
(limited preview). They are design exploration, not a spec: every org, repo,
count and digest shown is sample data.

Each screen is a standalone HTML file (open it in a browser; links between
screens work) with a PNG beside it. No scripts, no third-party assets.
They use the [design system](../design/design-system.md): the getfray.dev
tokens, the Fray logo, and the proposed status colours (marked as proposals
there).

| # | Screen | Files |
|---|---|---|
| 1 | Sign in, and the signed-in-but-not-admitted state | [HTML](01-sign-in.html) · [PNG](01-sign-in.png) |
| 2 | Post-install setup checklist | [HTML](02-setup.html) · [PNG](02-setup.png) |
| 3 | Org overview: plan usage, repositories, recent activity | [HTML](03-org-overview.html) · [PNG](03-org-overview.png) |
| 4 | Repository: stack tabs, baseline, open findings, scan history | [HTML](04-repository.html) · [PNG](04-repository.png) |
| 5 | Scan: merge gate, new / resolved / unchanged, findings, advisory | [HTML](05-scan.html) · [PNG](05-scan.png) |
| 6 | Finding: rule, redacted target, evidence, fix, waiver snippet | [HTML](06-finding.html) · [PNG](06-finding.png) |
| 7 | Data-flow diagram with findings marked | [HTML](07-data-flow-diagram.html) · [PNG](07-data-flow-diagram.png) |
| 8 | Waivers register | [HTML](08-waivers.html) · [PNG](08-waivers.png) |
| 9 | Org settings (view only) and install audit log | [HTML](09-org-settings.html) · [PNG](09-org-settings.png) |
| 10 | Operator: all organisations | [HTML](10-operator.html) · [PNG](10-operator.png) |

## Constraints taken from the docs

- **Read-only.** Waivers live in `.fray/waivers.yml`; repository selection
  changes on GitHub; other settings by request. No edit controls.
- **Redacted identifiers.** With redaction on (the default) Fray receives HMAC
  digests, never resource names, so targets show digest, kind, provider and
  `purpose`. Real addresses are in the PR comment, rendered in CI with the key.
- **Waiver reason and owner never leave CI**, so the register shows only id,
  rule, target digest and expiry.
- **Access scope**: repositories the user can see through the App installation,
  that are enrolled, in an allowlisted organisation. Sessions last 8 hours.
- **No third-party assets** (Content-Security-Policy), so system fonts only.
- **Operator page views are logged** for 12 months; the operator screen says so.

See [trust.md — Dashboard](../trust.md#dashboard) and
[privacy.md — Dashboard](../privacy.md#dashboard).

## Open decisions

These are proposals in the wireframes, not decisions yet:

- Repository and Scan are separate pages; named stacks are tabs on Repository.
- Rule names link to [docs/rules](../rules/README.md); there is no rules
  catalogue screen.
- The operator view is the customer app plus an "all organisations" table.
- Skipped runs (`rate_limited`, enrollment codes) appear in scan history; this
  assumes the API records them.
- Going from a digest back to a Terraform address relies on the PR comment.
- The org overview has an `installation_over_cap` banner that these exports
  hide (default state).
