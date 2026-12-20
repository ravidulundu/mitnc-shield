# MITNC Shield (prototype)

[![CI](https://github.com/ravidulundu/mitnc-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/ravidulundu/mitnc-shield/actions/workflows/ci.yml)

An **independent, opt-in, read-only** toolkit for auditing and planning narrow Cloudflare WAF rules on infrastructure you administer. Not affiliated with or endorsed by MITNC maintainers, Cloudflare, or Anthropic.

> **Status: prototype; not production-certified.** No deployment functionality exists in v0.1.2.

## Features

- Offline `expression`: generate a hostname-scoped Cloudflare WAF User-Agent expression.
- Read-only `audit`: verify the supplied hostname belongs to the selected zone, inspect its custom rules, and report whether an identical enabled block expression is already active.
- Rejects malformed hostnames and zone identifiers.
- Reads the API token from the environment without deliberately recording it, and does not create, replace or delete Cloudflare rules.
- Deterministic output and 8 passing unit tests in [GitHub Actions](https://github.com/ravidulundu/mitnc-shield/actions/runs/50655497408). Live Cloudflare integration testing remains pending.

## Install and run

Requires a Rust toolchain.

```sh
cargo build --release
cargo test
cargo run -- expression --host example.com
```

To perform a read-only audit, create a Cloudflare API token with the minimum read permissions for the target zone (including **Zone Read** and **Zone WAF Read** access). Never commit the token.

```sh
export CLOUDFLARE_API_TOKEN='YOUR_READ_ONLY_TOKEN'
cargo run -- audit --zone-id 0123456789abcdef0123456789abcdef --host example.com
```

You can add `--output report.json` to save a report. The command fails if the file already exists, avoiding unintended overwrites; no credentials are included. The audit uses only `GET` requests. `expression` uses a case-normalized hostname comparison to avoid incorrectly trusting the incoming Host header case. Matching is syntactic, not a full interpretation of Cloudflare rule semantics. If a custom ruleset does not exist, Cloudflare may return an HTTP error; this version reports it rather than creating one.

## Explicit non-goals

- No blocking all Anthropic traffic or identifying every Claude client.
- No bypassing GitHub's hosting or access rules; Cloudflare WAF applies only to traffic proxied by Cloudflare.
- No automatic IP/ASN list updates, firewall writes or changing existing rules.
- No claim that traffic filtering proves legal license compliance.
- No unsupported promises about enforcement or legal validity of MITNC.

A `robots.txt` directive is a voluntary crawl instruction; a Cloudflare WAF rule is enforced only on matching traffic passing through that zone. A User-Agent header can be forged.

## Future milestones

1. Read-only zone discovery and structured plan diff with explicit rule counts.
2. Verified, dated network-intelligence sources with licensing checks, diffs and an opt-in, per-range allowlist review.
3. Apply only with explicit confirmation and backups; verify API results and support safe rollback.
4. Other server-specific configuration generators, each with tests and documented constraints.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Start with a discussion/issue before adding new block lists or write operations.

## License

MITNC-1.0 as reproduced in [LICENSE](LICENSE). This is source-available; do not represent it as OSI-approved open source. The full upstream text and obligations should be reviewed before distributing or adopting it. The license text follows the MITNC upstream template, with the copyright line set to this project. The MITNC project is [the-shop/mitnc](https://github.com/the-shop/mitnc).
