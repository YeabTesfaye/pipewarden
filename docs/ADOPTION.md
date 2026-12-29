# Rolling it out in a real team

Turning on a blocking security check on day one usually fails. The team gets 200 old findings,
cannot merge, and removes the check. Roll out in steps.

## Week 0: connect

1. Add the workflow (see the README) with `report-only: true`.
2. Copy `policy/thresholds.yml` and `policy/allowlist.yml` into your repository.
3. Name two people: a **security owner** and a backup.

## Weeks 1 and 2: report only

The pipeline shows findings but does not fail on them. It still fails if a scanner breaks or an
accepted risk expires, so problems with the pipeline itself are found early.

Triage the baseline. For each blocking finding, choose one:

| Decision | Action |
|---|---|
| Real, easy to fix | Fix it now. Dependency upgrades are often the quickest win. |
| Real, needs work | Create a ticket. Add an allowlist entry that expires when the ticket is due. |
| Real secret | **Revoke or rotate it first.** Then remove it from the code. See below. |
| False positive | Add an allowlist entry with the reason. Report it to the rule's authors. |

A leaked secret stays in git history. Rotating it is the fix. After rotation, add an allowlist
entry (rule and file path) so the old commit does not block every build.

## Week 3: block

1. Remove `report-only: true` from the workflow (the default is `false`).
2. Make **Security gate** a required status check on the main branch (for a reusable workflow it
   appears as `security / Security gate`).
3. Tell the team what blocks: any secret, and Critical or High from the other scanners.

## Later: tighten

- Review warnings monthly. Move a scanner to `fail_on: [critical, high, medium]` when its
  medium findings are under control.
- Keep the weekly scheduled run. New CVEs appear in code that did not change.
- Turn on image signing and verify signatures at deploy time.

## False positives

1. Check that it really is one. Ask a second person for anything rated Critical.
2. Add an entry that is as narrow as possible: one rule, one file or package.
3. Write the reason so that a new team member understands it.
4. Set an expiry date. Six months is a reasonable maximum.

Inline `nosemgrep` and `gitleaks:allow` comments are **ignored** by this pipeline, so that accepted
risks are visible in one file. `.gitleaksignore` and `.trivyignore` files are still read by those
tools. Protect them like the allowlist, or do not use them.

## Who owns the allowlist

The **security owner** reviews every change. The `owner` field of each entry names the team that
must fix the problem. Enforce the review with a `CODEOWNERS` file and branch protection
("Require review from Code Owners"):

```
/policy/             @your-org/security
/.github/            @your-org/security
/.gitleaks.toml      @your-org/security
/.gitleaksignore     @your-org/security
/.trivyignore        @your-org/security
```

Without this, anyone who opens a pull request can accept their own risk in the same pull request.

## When an entry expires

The build fails and names the entry and its owner. The owner either fixes the finding, or
reviews the risk again and sets a new date in a reviewed pull request.

## What to measure

- Time from finding to fix.
- Number of allowlist entries, and how many were extended.
- Pipeline time added to a pull request.
- How often people ask to bypass the gate, and why.
