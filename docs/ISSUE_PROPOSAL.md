# Proposal: Independent, read-only Cloudflare WAF auditing companion (MITNC Shield)

I would like to contribute a small, optional companion tool for people who operate their own websites or documentation infrastructure and want to review narrowly scoped crawler restrictions.

**Why a separate tool?** The MITNC README currently provides `robots.txt` directives, which express crawling preferences but are not access controls. This proposal adds a practical *infrastructure-operator* workflow without changing the MITNC license text. It does not duplicate the MIT-to-MITNC adoption CLI discussed in #67 or the watermark proposal in #30.

## Initial scope (Rust prototype; CI verified)

- `expression --host example.com`: generate a hostname-scoped Cloudflare WAF expression offline.
- `audit --zone-id <zone> --host example.com`: make read-only API calls to confirm zone membership and inspect the existing custom WAF ruleset.
- Emit a JSON plan and identify whether the *identical* enabled block expression is present.
- Validate hostnames and zone IDs; require a least-privilege API token read from the environment.
- Include a CI workflow and eight passing unit tests; `cargo fmt`, `cargo clippy` and `cargo test` passed in [GitHub Actions](https://github.com/ravidulundu/mitnc-shield/actions/runs/50655497408). Live Cloudflare integration tests are pending.

Example proposed expression:

```text
(lower(http.host) eq "example.com") and (lower(http.user_agent) contains "claudebot" or lower(http.user_agent) contains "claude-searchbot" or lower(http.user_agent) contains "claude-user" or lower(http.user_agent) contains "claude-web" or lower(http.user_agent) contains "anthropic-ai")
```

## Explicit limitations and safety design

- This is **independent**, **optional**, and **not an MITNC enforcement guarantee** or a substitute for a license.
- It cannot block access to GitHub-hosted repositories; Cloudflare only governs traffic passing through a configured Cloudflare zone.
- User-Agent headers can be forged. They are not evidence of a requester's identity or a license violation.
- The first version does **not** deploy, replace, or delete rules. An absent custom ruleset is an error, not a reason to create one silently.
- Broad IP/ASN lists are intentionally excluded until attribution, source licensing, and false-positive risks have been reviewed.
- It does not claim endorsement by MITNC maintainers, Cloudflare, or other parties.

## Maintainer questions

1. Would a short, opt-in **"Web infrastructure controls"** section fit the README after the companion tool has a public repository and CI results?
2. Would you prefer a documentation-only PR pointing to a separately maintained project, rather than adding code to this license repository?
3. Do you have naming or contribution expectations for independent companion tools?

The initial Rust prototype and documentation are published at https://github.com/ravidulundu/mitnc-shield. The verified CI run is linked above; I welcome maintainer feedback before requesting a README link or PR. I welcome feedback on scope and accuracy.

— @ravidulundu
