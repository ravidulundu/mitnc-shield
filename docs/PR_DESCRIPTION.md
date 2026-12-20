# Proposed README change — submit only after public repository and CI verification

**Title:** docs: document optional Cloudflare WAF audits for self-hosted sites

## Summary

Clarify that `robots.txt` is voluntary, and that operators who control their own websites or documentation infrastructure may optionally use Cloudflare WAF User-Agent filters. Link to the independently maintained MITNC Shield project only after a publicly reviewable release and CI results exist.

## Suggested README insertion (after the existing robots.txt example)

### Optional web infrastructure controls

For websites and documentation infrastructure you administer, you can supplement `robots.txt` instructions with narrow, hostname-scoped request filtering at your WAF or reverse proxy. These controls affect only traffic routed through the infrastructure you control; they cannot prevent access to GitHub-hosted repository content. User-Agent identifiers may be spoofed, and filtering does not establish a requester's legal identity or prove license compliance.

An independent, optional Rust-based prototype for generating and auditing Cloudflare WAF expressions is available at https://github.com/ravidulundu/mitnc-shield **[ADD THIS LINK ONLY AFTER REPOSITORY EXISTS AND TESTS PASS]**. It does not modify Cloudflare settings automatically, and is not endorsed by the MITNC maintainers.

## Checklist

- [x] A public source repository exists.
- [ ] CI has passed `cargo fmt`, `cargo clippy`, and `cargo test`.
- [ ] Maintainers are comfortable linking third-party tooling.
- [ ] No changes are made to MITNC LICENSE contents.
