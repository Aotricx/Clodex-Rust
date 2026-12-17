//! Go `golang.org/x/net/http/httpproxy`: proxy selection from `HTTP_PROXY`,
//! `HTTPS_PROXY` and `NO_PROXY`.

use std::net::IpAddr;

use super::url::{Url, split_host_port};
use crate::util::go_quote;

/// Proxy configuration with the semantics of Go's `http.ProxyFromEnvironment`.
#[derive(Clone, Default)]
pub struct ProxyConfig {
    http: Option<Result<Url, String>>,
    https: Option<Result<Url, String>>,
    no_proxy: NoProxy,
    /// Running as a CGI script, where HTTP_PROXY is attacker-controlled.
    cgi: bool,
}

#[derive(Debug, Clone, Default)]
struct NoProxy {
    all: bool,
    addresses: Vec<(IpAddr, u32, String)>,
    domains: Vec<Domain>,
}

#[derive(Debug, Clone)]
struct Domain {
    /// With a leading dot.
    suffix: String,
    port: String,
    match_host: bool,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("http_configured", &self.http.is_some())
            .field("https_configured", &self.https.is_some())
            .finish_non_exhaustive()
    }
}

impl ProxyConfig {
    /// Never use a proxy.
    pub fn none() -> Self {
        ProxyConfig::default()
    }

    /// Reads the process environment (upper-case names win).
    pub fn from_env() -> Self {
        ProxyConfig::from_lookup(|name| std::env::var(name).ok())
    }

    /// Like [`from_env`](Self::from_env) with a custom variable lookup.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let any = |names: [&str; 2]| {
            let mut values = names.iter().filter_map(|name| lookup(name));
            values.find(|value| !value.is_empty()).unwrap_or_default()
        };
        ProxyConfig {
            http: parse_proxy(&any(["HTTP_PROXY", "http_proxy"])),
            https: parse_proxy(&any(["HTTPS_PROXY", "https_proxy"])),
            no_proxy: NoProxy::parse(&any(["NO_PROXY", "no_proxy"])),
            cgi: lookup("REQUEST_METHOD").is_some_and(|value| !value.is_empty()),
        }
    }

    /// The proxy to use for `url`, `None` for a direct connection.
    pub fn proxy_for(&self, url: &Url) -> Result<Option<&Url>, String> {
        let proxy = match url.scheme.as_str() {
            "https" => &self.https,
            "http" => {
                // Go treats an unusable proxy address as unset.
                if self.cgi && matches!(self.http, Some(Ok(_))) {
                    return Err("refusing to use HTTP_PROXY value in CGI environment; \
                                see golang.org/s/cgihttpproxy"
                        .into());
                }
                &self.http
            }
            _ => &None,
        };
        let Some(Ok(proxy)) = proxy else {
            return Ok(None);
        };
        let port = match url.port() {
            "" if url.scheme == "https" => "443",
            "" => "80",
            port => port,
        };
        Ok(self.no_proxy.allows(url.hostname(), port).then_some(proxy))
    }
}

fn parse_proxy(value: &str) -> Option<Result<Url, String>> {
    if value.is_empty() {
        return None;
    }
    let parsed = Url::parse(value);
    if let Ok(url) = &parsed
        && !url.scheme.is_empty()
        && !url.host.is_empty()
    {
        return Some(parsed.map_err(|e| e.to_string()));
    }
    // Probably "host:port" without a scheme.
    if let Ok(url) = Url::parse(&format!("http://{value}")) {
        return Some(Ok(url));
    }
    Some(parsed.map_err(|e| format!("invalid proxy address {}: {e}", go_quote(value))))
}

/// An address with IPv4-mapped IPv6 folded to IPv4, as Go compares them.
fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn network(ip: IpAddr, prefix: u32) -> (bool, u128) {
    let (v4, bits, width) = match ip {
        IpAddr::V4(ip) => (true, u128::from(ip.to_bits()), 32),
        IpAddr::V6(ip) => (false, ip.to_bits(), 128),
    };
    (v4, bits.checked_shr(width - prefix).unwrap_or(0))
}

impl NoProxy {
    fn parse(value: &str) -> Self {
        let mut out = NoProxy::default();
        for entry in value.split(',') {
            let entry = entry.trim().to_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                out.all = true;
                return out;
            }
            if let Some((address, prefix)) = entry.split_once('/')
                && let (Some(ip), Ok(prefix)) = (parse_ip(address), prefix.parse::<u32>())
                && prefix <= if ip.is_ipv4() { 32 } else { 128 }
            {
                out.addresses.push((ip, prefix, String::new()));
                continue;
            }
            // A bare IPv6 address is not host:port.
            let (host, port) = match parse_ip(&entry) {
                Some(_) => (entry.as_str(), ""),
                None => split_host_port(&entry),
            };
            let host = host.strip_suffix('.').unwrap_or(host);
            if let Some(ip) = parse_ip(host) {
                let width = if ip.is_ipv4() { 32 } else { 128 };
                out.addresses.push((ip, width, port.to_string()));
                continue;
            }
            let host = match host.strip_prefix('*') {
                Some(rest) if rest.starts_with('.') => rest,
                _ => host,
            };
            if host.is_empty() {
                continue;
            }
            let match_host = !host.starts_with('.');
            out.domains.push(Domain {
                suffix: if match_host {
                    format!(".{host}")
                } else {
                    host.to_string()
                },
                port: port.to_string(),
                match_host,
            });
        }
        out
    }

    fn allows(&self, host: &str, port: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        let ip = parse_ip(host);
        if host.eq_ignore_ascii_case("localhost")
            || ip.is_some_and(|ip| ip.is_loopback())
            || self.all
        {
            return false;
        }
        let host = host.trim().to_lowercase();
        let port_matches = |wanted: &str| wanted.is_empty() || wanted == port;
        let excluded_address = ip.is_some_and(|ip| {
            self.addresses.iter().any(|(net, prefix, wanted)| {
                net.is_ipv4() == ip.is_ipv4()
                    && network(*net, *prefix) == network(ip, *prefix)
                    && port_matches(wanted)
            })
        });
        let excluded_domain = self.domains.iter().any(|domain| {
            (host.ends_with(&domain.suffix) || domain.match_host && host == domain.suffix[1..])
                && port_matches(&domain.port)
        });
        !excluded_address && !excluded_domain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choose(vars: &[(&str, &str)], url: &str) -> String {
        let config = ProxyConfig::from_lookup(|name| {
            let found = vars.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| value.to_string())
        });
        match config.proxy_for(&Url::parse(url).unwrap()) {
            Ok(Some(proxy)) => proxy.to_string(),
            Ok(None) => "direct".into(),
            Err(e) => e,
        }
    }

    #[test]
    fn proxy_debug_omits_userinfo() {
        let config = ProxyConfig::from_lookup(|_| Some("https://user:secret@proxy.example".into()));
        assert!(!format!("{config:?}").contains("secret"));
    }

    /// Cases from Go's httpproxy tests.
    #[test]
    fn selects_like_go() {
        let http = |value| choose(&[("HTTP_PROXY", value)], "http://example.com/");
        assert_eq!(http("127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(
            http("cache.corp.example.com:1234"),
            "http://cache.corp.example.com:1234"
        );
        assert_eq!(
            http("cache.corp.example.com"),
            "http://cache.corp.example.com"
        );
        assert_eq!(
            http("https://cache.corp.example.com"),
            "https://cache.corp.example.com"
        );
        assert_eq!(http("socks5://127.0.0.1"), "socks5://127.0.0.1");
        assert_eq!(http(""), "direct");
        assert_eq!(
            choose(&[("HTTP_PROXY", "p")], "https://example.com/"),
            "direct"
        );
        let both = [
            ("HTTP_PROXY", "h"),
            ("https_proxy", "s"),
            ("HTTPS_PROXY", ""),
        ];
        assert_eq!(choose(&both, "https://secure.tld/"), "http://s");
        assert_eq!(choose(&both, "http://insecure.tld/"), "http://h");
        let cgi = [("HTTP_PROXY", "h"), ("REQUEST_METHOD", "GET")];
        assert!(choose(&cgi, "http://example.com/").starts_with("refusing to use HTTP_PROXY"));
        for host in [
            "localhost",
            "LOCALHOST",
            "Localhost.",
            "127.0.0.1.",
            "127.0.0.1",
            "127.0.0.2:80",
            "[::1]:99",
        ] {
            assert_eq!(
                choose(&[("HTTP_PROXY", "p")], &format!("http://{host}/")),
                "direct"
            );
        }
    }

    #[test]
    fn no_proxy_rules() {
        const LIST: &str = "foobar.com, .barbaz.net, *.wild.org, example.com:81, 192.168.1.1, \
             192.168.1.2:81, 192.168.1.4:80, 10.0.0.0/30, 2001:db8::52:0:1, 2002:db8:a::45/64";
        for (host, proxied) in [
            ("foobar.com", false),
            ("foobar.com.", false),
            ("www.foobar.com", false),
            ("foofoobar.com", true),
            ("FOOBAR.com", false),
            ("barbaz.net", true),
            ("www.barbaz.net", false),
            ("wild.org", true),
            ("a.wild.org", false),
            ("example.com", true),
            ("example.com:81", false),
            ("192.168.1.1", false),
            ("192.168.1.2", true),
            ("192.168.1.2:81", false),
            ("192.168.1.3", true),
            ("192.168.1.4", false),
            ("10.0.0.2", false),
            ("10.0.0.4", true),
            ("[2001:db8::52:0:1]", false),
            ("[2001:db8::52:0:2]", true),
            ("[2002:db8:a:0:0:0:0:123]", false),
            ("[fe80::424b:c8be:1643:a1b6]", true),
        ] {
            let vars = [("HTTP_PROXY", "p"), ("NO_PROXY", LIST)];
            let got = choose(&vars, &format!("http://{host}/"));
            assert_eq!(got != "direct", proxied, "{host}");
        }
        let all = [("HTTP_PROXY", "p"), ("no_proxy", "x, *")];
        assert_eq!(choose(&all, "http://example.com/"), "direct");
    }
}
