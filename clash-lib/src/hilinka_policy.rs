//! 按现有 DNS 规则顺序决策出口；域名索引共享编译结果，不为每个国内域名创建 HTTP 客户端。
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Direct,
    Proxy,
    Fake,
    Block,
    Empty,
}

enum Matcher {
    Domain {
        exact: HashSet<String>,
        suffix: HashSet<String>,
        keyword: Vec<String>,
        regex: Vec<regex::Regex>,
    },
    Set(Vec<String>),
    Query(Vec<u16>),
    Logical(bool, Vec<Condition>),
}

struct Condition {
    matchers: Vec<Matcher>,
    invert: bool,
}
struct Rule {
    condition: Condition,
    group: Group,
}

pub struct Policy {
    rules: Vec<Rule>,
    sets: HashMap<String, Vec<Condition>>,
    final_group: Group,
    pub ipv6: bool,
}

fn values(value: &Value) -> Result<Vec<String>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    match value {
        Value::String(value) => Ok(vec![value.to_owned()]),
        Value::Array(values) => values
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .context("invalid DNS matcher value")
            })
            .collect(),
        _ => bail!("invalid DNS matcher list"),
    }
}

fn group(server: &str) -> Result<Group> {
    Ok(match server {
        "bootstrap" | "smartdns-direct" | "local-direct" | "custom-direct" => {
            Group::Direct
        }
        "smartdns" | "cloudflare" | "local" => Group::Proxy,
        name if name.contains("fake") => Group::Fake,
        _ => bail!("unrecognized DNS server policy: {server}"),
    })
}

impl Condition {
    fn compile(value: &Value, provider: bool) -> Result<Self> {
        let mut matchers = Vec::new();
        let mut exact = HashSet::new();
        let mut suffix = HashSet::new();
        let mut keyword = Vec::new();
        let mut regex = Vec::new();
        for (key, value) in value.as_object().context("invalid DNS rule")? {
            match key.as_str() {
                "domain" => {
                    for name in values(value)? {
                        exact
                            .insert(name.trim_end_matches('.').to_ascii_lowercase());
                    }
                }
                "domain_suffix" => {
                    for name in values(value)? {
                        suffix
                            .insert(name.trim_end_matches('.').to_ascii_lowercase());
                    }
                }
                "domain_keyword" => keyword.extend(values(value)?),
                "domain_regex" => {
                    for pattern in values(value)? {
                        regex.push(regex::Regex::new(&pattern)?);
                    }
                }
                "rule_set" => matchers.push(Matcher::Set(values(value)?)),
                "query_type" => {
                    let values = value
                        .as_array()
                        .cloned()
                        .unwrap_or_else(|| vec![value.clone()]);
                    let mut types = Vec::new();
                    for kind in values {
                        types.push(match kind.as_str() {
                            Some("A") => 1,
                            Some("AAAA") => 28,
                            Some("HTTPS") => 65,
                            Some("SVCB") => 64,
                            Some("TXT") => 16,
                            Some("PTR") => 12,
                            Some("SRV") => 33,
                            Some("MX") => 15,
                            Some(other) => {
                                bail!("unsupported DNS query type {other}")
                            }
                            None => kind
                                .as_u64()
                                .and_then(|v| u16::try_from(v).ok())
                                .context("invalid query type")?,
                        });
                    }
                    matchers.push(Matcher::Query(types));
                }
                "rules" => {
                    ensure!(value.is_array(), "logical DNS rule must contain array");
                    matchers.push(Matcher::Logical(
                        true,
                        value
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|v| Self::compile(v, provider))
                            .collect::<Result<_>>()?,
                    ));
                }
                "ip_cidr" if provider => {} // 解析前没有目标 IP，GEOIP 不能作为域名分流条件。
                "server" | "action" | "rcode" | "type" | "mode" | "invert" => {}
                _ => bail!("unsupported DNS policy matcher {key}"),
            }
        }
        for matcher in &mut matchers {
            if let Matcher::Logical(and, _) = matcher {
                *and = match value["mode"].as_str() {
                    Some("and") => true,
                    Some("or") => false,
                    _ => bail!("invalid logical DNS mode"),
                };
            }
        }
        if !exact.is_empty()
            || !suffix.is_empty()
            || !keyword.is_empty()
            || !regex.is_empty()
        {
            matchers.push(Matcher::Domain {
                exact,
                suffix,
                keyword,
                regex,
            });
        }
        Ok(Self {
            matchers,
            invert: value["invert"].as_bool().unwrap_or(false),
        })
    }

    fn matches(
        &self,
        host: &str,
        query: u16,
        sets: &HashMap<String, Vec<Condition>>,
        depth: usize,
    ) -> bool {
        if depth > 16 {
            return false;
        }
        let matched = !self.matchers.is_empty()
            && self.matchers.iter().all(|matcher| match matcher {
                Matcher::Domain {
                    exact,
                    suffix,
                    keyword,
                    regex,
                } => {
                    if exact.contains(host) || suffix.contains(host) {
                        return true;
                    }
                    let mut remaining = host;
                    while let Some(index) = remaining.find('.') {
                        if suffix.contains(&remaining[index..])
                            || suffix.contains(&remaining[index + 1..])
                        {
                            return true;
                        }
                        remaining = &remaining[index + 1..];
                    }
                    keyword.iter().any(|value| host.contains(value))
                        || regex.iter().any(|value| value.is_match(host))
                }
                Matcher::Query(types) => types.contains(&query),
                Matcher::Set(tags) => tags.iter().any(|tag| {
                    sets.get(tag).is_some_and(|rules| {
                        rules
                            .iter()
                            .any(|r| r.matches(host, query, sets, depth + 1))
                    })
                }),
                Matcher::Logical(and, rules) => {
                    if *and {
                        rules
                            .iter()
                            .all(|r| r.matches(host, query, sets, depth + 1))
                    } else {
                        rules
                            .iter()
                            .any(|r| r.matches(host, query, sets, depth + 1))
                    }
                }
            });
        matched != self.invert
    }
}

/// 本机服务发现与 RFC 6303 私网反向区没有公网权威答案，直接返回 NODATA。
/// 避免后台发现请求占用代理 DNS 连接；公网反向区仍按原有规则处理。
fn local_empty_query(host: &str, query: u16) -> bool {
    if host == "_dns.resolver.arpa"
        || host.ends_with("._dns-sd._udp.lan")
        || host.ends_with("._dns-sd._udp.home.arpa")
        || host == "local"
        || host.ends_with(".local")
    {
        return true;
    }
    if query != 12 {
        return false;
    }
    if [
        "10.in-addr.arpa",
        "168.192.in-addr.arpa",
        "127.in-addr.arpa",
        "254.169.in-addr.arpa",
        "18.198.in-addr.arpa",
        "19.198.in-addr.arpa",
        "c.f.ip6.arpa",
        "d.f.ip6.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
    ]
    .iter()
    .any(|zone| {
        host == *zone
            || host
                .strip_suffix(zone)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }) {
        return true;
    }
    host.strip_suffix(".172.in-addr.arpa")
        .and_then(|prefix| prefix.rsplit('.').next())
        .and_then(|second| second.parse::<u8>().ok())
        .is_some_and(|second| (16..=31).contains(&second))
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        Self::from_value(&serde_json::from_slice(&std::fs::read(path)?)?)
    }
    pub fn from_value(value: &Value) -> Result<Self> {
        let mut sets = HashMap::new();
        for (tag, raw) in value["rule_sets"]
            .as_object()
            .context("DNS rule sets missing")?
        {
            let rules = raw
                .as_array()
                .context("invalid DNS rule set")?
                .iter()
                .map(|r| Condition::compile(r, true))
                .collect::<Result<Vec<_>>>()?;
            sets.insert(tag.to_owned(), rules);
        }
        let mut rules = Vec::new();
        for rule in value["dns"]["rules"]
            .as_array()
            .context("DNS rules missing")?
        {
            let selected = if rule["action"] == "predefined" {
                match rule["rcode"].as_str() {
                    Some("REFUSED") => Group::Block,
                    Some("NOERROR") => Group::Empty,
                    _ => bail!("unsupported predefined DNS response"),
                }
            } else {
                group(rule["server"].as_str().context("DNS rule server missing")?)?
            };
            let condition = Condition::compile(rule, false)?;
            fn check_refs(
                c: &Condition,
                sets: &HashMap<String, Vec<Condition>>,
            ) -> Result<()> {
                for matcher in &c.matchers {
                    match matcher {
                        Matcher::Set(tags) => {
                            for tag in tags {
                                ensure!(
                                    sets.contains_key(tag),
                                    "missing DNS provider {tag}"
                                );
                            }
                        }
                        Matcher::Logical(_, rules) => {
                            for r in rules {
                                check_refs(r, sets)?;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
            check_refs(&condition, &sets)?;
            rules.push(Rule {
                condition,
                group: selected,
            });
        }
        Ok(Self {
            rules,
            sets,
            final_group: group(
                value["dns"]["final"]
                    .as_str()
                    .context("DNS final missing")?,
            )?,
            ipv6: value["ipv6"].as_bool().unwrap_or(false),
        })
    }
    pub fn select(&self, host: &str, query: u16) -> Group {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if local_empty_query(&host, query) {
            return Group::Empty;
        }
        self.rules
            .iter()
            .find(|rule| rule.condition.matches(&host, query, &self.sets, 0))
            .map(|rule| rule.group)
            .unwrap_or(self.final_group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn ordered_custom_game_china_policy_keeps_exceptions_and_query_type() {
        let source = json!({"dns":{"final":"smartdns","rules":[
            {"domain":["api.game.test"],"server":"bootstrap"},
            {"domain_suffix":["blocked.test"],"action":"predefined","rcode":"REFUSED"},
            {"type":"logical","mode":"and","rules":[{"domain_suffix":["proxy.test"]},{"rule_set":["games"],"invert":true}],"server":"smartdns"},
            {"rule_set":["games"],"query_type":["A","AAAA"],"server":"special-proxy-fakeip"},
            {"rule_set":["china"],"server":"smartdns-direct"}
        ]},"rule_sets":{"games":[{"domain_suffix":["game.test"]}],"china":[{"domain_suffix":["cn"]},{"ip_cidr":["1.0.0.0/8"]}]}});
        let p = Policy::from_value(&source).unwrap();
        assert_eq!(p.select("api.game.test", 1), Group::Direct);
        assert_eq!(p.select("sub.game.test", 1), Group::Fake);
        assert_eq!(p.select("sub.game.test", 65), Group::Proxy);
        assert_eq!(p.select("example.cn", 1), Group::Direct);
        assert_eq!(p.select("outside.test", 1), Group::Proxy);
        assert_eq!(p.select("blocked.test", 1), Group::Block);
    }
    #[test]
    fn missing_provider_is_an_error_instead_of_unmatched_rule() {
        assert!(Policy::from_value(&json!({"dns":{"final":"smartdns","rules":[{"rule_set":["missing"],"server":"smartdns"}]},"rule_sets":{}})).is_err());
    }
    #[test]
    fn local_discovery_and_private_reverse_queries_do_not_use_public_upstreams() {
        let p = Policy::from_value(
            &json!({"dns":{"final":"smartdns","rules":[]},"rule_sets":{}}),
        )
        .unwrap();
        for (host, kind) in [
            ("lb._dns-sd._udp.lan.", 12),
            ("236.33.168.192.in-addr.arpa.", 12),
            ("lb._dns-sd._udp.0.126.126.10.in-addr.arpa.", 12),
            ("1.16.172.in-addr.arpa", 12),
            ("1.31.172.in-addr.arpa", 12),
            ("_dns.resolver.arpa.", 64),
            ("printer.local", 1),
        ] {
            assert_eq!(p.select(host, kind), Group::Empty, "{host}");
        }
        for host in [
            "8.8.8.8.in-addr.arpa",
            "1.15.172.in-addr.arpa",
            "1.32.172.in-addr.arpa",
            "www.google.com",
            "notlocal.example",
            "local.example",
            "lb._dns-sd._udp.example.com",
        ] {
            assert_eq!(p.select(host, 12), Group::Proxy, "{host}");
        }
    }
}
