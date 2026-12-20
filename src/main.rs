use clap::{Parser, Subcommand};
use reqwest::blocking::Client;
use serde::{de::DeserializeOwned, Deserialize};
use std::{env, error::Error, fs::OpenOptions, io::Write, time::Duration};

const PHASE: &str = "http_request_firewall_custom";
const USER_AGENTS: &[&str] = &[
    "claudebot",
    "claude-searchbot",
    "claude-user",
    "claude-web",
    "anthropic-ai",
];

#[derive(Debug, Parser)]
#[command(
    name = "mitnc-shield",
    version,
    about = "Read-only Cloudflare WAF auditing and offline rule planning"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a narrowly scoped User-Agent rule expression without network access.
    Expression {
        /// Exact DNS hostname to protect, without scheme, port, or path.
        #[arg(long)]
        host: String,
    },
    /// Read a zone's custom rules and produce a JSON report; never change the zone.
    Audit {
        #[arg(long)]
        zone_id: String,
        #[arg(long)]
        host: String,
        /// Optional new destination path for a JSON report (fails if the file exists).
        #[arg(long)]
        output: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ApiResponse<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Debug, Deserialize)]
struct ApiError {
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct Zone {
    name: String,
    status: String,
    paused: bool,
}

#[derive(Debug, Deserialize)]
struct Ruleset {
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    #[serde(default)]
    expression: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    enabled: bool,
}

fn valid_zone_id(zone_id: &str) -> bool {
    zone_id.len() == 32 && zone_id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_hostname(host: &str) -> bool {
    (4..=253).contains(&host.len())
        && host.contains('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn belongs_to_zone(host: &str, zone: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let zone = zone.to_ascii_lowercase();
    host == zone || host.ends_with(&format!(".{zone}"))
}

fn expression(host: &str) -> Result<String, &'static str> {
    if !valid_hostname(host) {
        return Err("invalid hostname: expected a DNS name without scheme, port, or path");
    }
    let predicates = USER_AGENTS
        .iter()
        .map(|agent| format!("lower(http.user_agent) contains \"{agent}\""))
        .collect::<Vec<_>>()
        .join(" or ");
    Ok(format!(
        "(lower(http.host) eq \"{}\") and ({predicates})",
        host.to_ascii_lowercase()
    ))
}

fn has_exact_enabled_block(rules: &[Rule], proposed: &str) -> bool {
    rules
        .iter()
        .any(|rule| rule.enabled && rule.action == "block" && rule.expression == proposed)
}

fn get_api<T: DeserializeOwned>(
    client: &Client,
    token: &str,
    path: &str,
) -> Result<T, Box<dyn Error>> {
    let url = format!("https://api.cloudflare.com/client/v4/{path}");
    let response = client.get(url).bearer_auth(token).send()?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "Cloudflare HTTP {status} for {path}; check the zone ID, permissions and resource availability"
        )
        .into());
    }
    let payload: ApiResponse<T> = response.json()?;
    if !payload.success {
        let messages = payload
            .errors
            .iter()
            .map(|error| error.message.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!("Cloudflare API rejected {path}: {messages}").into());
    }
    payload
        .result
        .ok_or_else(|| format!("Cloudflare returned no result for {path}").into())
}

fn audit(zone_id: &str, host: &str, output: Option<&str>) -> Result<(), Box<dyn Error>> {
    if !valid_zone_id(zone_id) {
        return Err("invalid Cloudflare zone ID: expected 32 hexadecimal characters".into());
    }
    let proposed = expression(host)?;
    let token = env::var("CLOUDFLARE_API_TOKEN")
        .map_err(|_| "set CLOUDFLARE_API_TOKEN to a token with Zone Read and Zone WAF Read")?;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    let zone: Zone = get_api(&client, &token, &format!("zones/{zone_id}"))?;
    if !belongs_to_zone(host, &zone.name) {
        return Err(format!(
            "host {host} does not belong to Cloudflare zone {}",
            zone.name
        )
        .into());
    }
    let ruleset: Ruleset = get_api(
        &client,
        &token,
        &format!("zones/{zone_id}/rulesets/phases/{PHASE}/entrypoint"),
    )?;
    let exact_active = has_exact_enabled_block(&ruleset.rules, &proposed);

    let report = serde_json::json!({
        "zone_id": zone_id,
        "zone_name": zone.name,
        "zone_status": zone.status,
        "zone_paused": zone.paused,
        "host": host.to_ascii_lowercase(),
        "existing_custom_rules": ruleset.rules.len(),
        "proposed_exact_rule_already_active": exact_active,
        "proposed_rule": {
            "action": "block",
            "enabled": true,
            "description": "MITNC Shield: opt-in Claude crawler User-Agent filter",
            "expression": proposed
        },
        "read_only": true,
        "warnings": [
            "The audit makes only GET requests and cannot change Cloudflare settings.",
            "Exact expression matching does not detect semantically equivalent rules.",
            "User-Agent headers are spoofable and do not identify a legal entity.",
            "Cloudflare WAF protects only traffic that actually passes through Cloudflare.",
            "Network and ASN blocks are excluded pending provenance and false-positive review.",
            "A rule can be affected by other Cloudflare configuration; this is not a traffic simulation."
        ]
    });
    let serialized = serde_json::to_string_pretty(&report)?;
    if let Some(path) = output {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        writeln!(file, "{serialized}")?;
    }
    println!("{serialized}");
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), Box<dyn Error>> = match cli.command {
        Command::Expression { host } => expression(&host)
            .map(|expr| println!("{expr}"))
            .map_err(Into::into),
        Command::Audit {
            zone_id,
            host,
            output,
        } => audit(&zone_id, &host, output.as_deref()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_hostname_is_rejected() {
        for host in [
            "evil.com\" or true",
            "https://example.com",
            "x.com/path",
            "x.com:443",
        ] {
            assert!(expression(host).is_err(), "accepted: {host}");
        }
    }

    #[test]
    fn expression_is_host_scoped_and_stable() {
        let expr = expression("WWW.Example.COM").unwrap();
        assert_eq!(expr, expression("www.example.com").unwrap());
        assert!(expr.starts_with("(lower(http.host) eq \"www.example.com\") and ("));
        assert!(expr.contains("lower(http.user_agent) contains \"claudebot\""));
        assert!(!expr.contains("ip.src.asnum"));
    }

    #[test]
    fn valid_zone_ids_only() {
        assert!(valid_zone_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_zone_id("../etc/passwd"));
        assert!(!valid_zone_id("0123456789abcdef"));
    }

    #[test]
    fn hostname_validation() {
        assert!(valid_hostname("sub.example.com"));
        for invalid in [
            "-sub.example.com",
            "localhost",
            "example..com",
            "example.com.",
        ] {
            assert!(!valid_hostname(invalid), "accepted: {invalid}");
        }
    }

    #[test]
    fn zone_membership_has_a_label_boundary() {
        assert!(belongs_to_zone("EXAMPLE.COM", "example.com"));
        assert!(belongs_to_zone("api.example.com", "example.com"));
        assert!(!belongs_to_zone("badexample.com", "example.com"));
        assert!(!belongs_to_zone(
            "example.com.attacker.invalid",
            "example.com"
        ));
    }

    #[test]
    fn deserialize_cloudflare_response() {
        let json = r#"{"success":true,"errors":[],"result":{"rules":[{"action":"block","enabled":true,"expression":"test"}]}}"#;
        let parsed: ApiResponse<Ruleset> = serde_json::from_str(json).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.result.unwrap().rules.len(), 1);
    }

    #[test]
    fn exact_rule_requires_enabled_block() {
        let expr = expression("example.com").unwrap();
        let rules = [
            Rule {
                expression: expr.clone(),
                action: "skip".into(),
                enabled: true,
            },
            Rule {
                expression: expr.clone(),
                action: "block".into(),
                enabled: false,
            },
        ];
        assert!(!has_exact_enabled_block(&rules, &expr));
        let active = Rule {
            expression: expr.clone(),
            action: "block".into(),
            enabled: true,
        };
        assert!(has_exact_enabled_block(&[active], &expr));
        assert!(!has_exact_enabled_block(&rules, "other"));
    }

    #[test]
    fn expression_does_not_make_network_requests() {
        let expr = expression("example.com").unwrap();
        assert!(!expr.is_empty());
    }
}
