use crate::config::Defaults;
use crate::errors::*;
use hyper_util::client::legacy::connect::dns::GaiResolver;
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    redirect,
};
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tower_service::Service;
use url::Url;

const LOCAL_NETWORKS: &[IpNetwork] = &[
    // 0.0.0.0/8
    ipv4_network(0, 0, 0, 0, 8).unwrap(),
    // 10.0.0.0/8
    ipv4_network(10, 0, 0, 0, 8).unwrap(),
    // 100.64.0.0/10
    ipv4_network(100, 64, 0, 0, 10).unwrap(),
    // 127.0.0.0/8
    ipv4_network(127, 0, 0, 0, 8).unwrap(),
    // 169.254.0.0/16
    ipv4_network(169, 254, 0, 0, 16).unwrap(),
    // 172.16.0.0/12
    ipv4_network(172, 16, 0, 0, 12).unwrap(),
    // 192.168.0.0/16
    ipv4_network(192, 168, 0, 0, 16).unwrap(),
    // 224.0.0.0/4
    ipv4_network(224, 0, 0, 0, 4).unwrap(),
    // ::/8
    ipv6_network(0, 0, 0, 0, 0, 0, 0, 0, 8).unwrap(),
    // fc00::/7
    ipv6_network(0xfc00, 0, 0, 0, 0, 0, 0, 0, 7).unwrap(),
    // fe80::/10
    ipv6_network(0xfe80, 0, 0, 0, 0, 0, 0, 0, 10).unwrap(),
    // fec0::/10
    ipv6_network(0xfec0, 0, 0, 0, 0, 0, 0, 0, 10).unwrap(),
    // ff00::/8
    ipv6_network(0xff00, 0, 0, 0, 0, 0, 0, 0, 8).unwrap(),
];

fn is_local(ip: &IpAddr) -> bool {
    LOCAL_NETWORKS.iter().any(|net| net.contains(*ip))
}

const fn ipv4_network(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Option<IpNetwork> {
    // this code is slightly unusual, to satisfy the `const fn`` requirements
    let Some(net) = Ipv4Network::new_checked(Ipv4Addr::new(a, b, c, d), prefix) else {
        return None;
    };
    Some(IpNetwork::V4(net))
}

#[allow(clippy::too_many_arguments)]
const fn ipv6_network(
    a: u16,
    b: u16,
    c: u16,
    d: u16,
    e: u16,
    f: u16,
    g: u16,
    h: u16,
    prefix: u8,
) -> Option<IpNetwork> {
    // this code is slightly unusual, to satisfy the `const fn`` requirements
    let Some(net) = Ipv6Network::new_checked(Ipv6Addr::new(a, b, c, d, e, f, g, h), prefix) else {
        return None;
    };
    Some(IpNetwork::V6(net))
}

struct Resolver {
    gai: GaiResolver,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            gai: GaiResolver::new(),
        }
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        trace!("Resolving name: {:?}", name);
        let mut this = self.gai.clone();
        Box::pin(async move {
            let name = name.as_str().parse()?;
            let mut addrs = this
                .call(name)
                .await?
                .filter(|addr| !is_local(&addr.ip()))
                .peekable();
            if addrs.peek().is_none() {
                return Err(std::io::Error::other("no non-local addresses found").into());
            }
            Ok(Box::new(addrs) as Addrs)
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct Settings<'a> {
    pub system_proxy: bool,
    pub block_local_networks: bool,
    pub proxy: Option<Url>,
    pub user_agent: Cow<'a, str>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
}

impl Default for Settings<'static> {
    fn default() -> Self {
        Self {
            system_proxy: true,
            block_local_networks: true,
            proxy: None,
            user_agent: Cow::Borrowed("ohttp-relay"),
            connect_timeout: Duration::from_secs(15),
            read_timeout: Duration::from_secs(30),
        }
    }
}

impl<'a> From<&'a Defaults> for Settings<'a> {
    fn from(defaults: &'a Defaults) -> Self {
        Self {
            system_proxy: true,
            block_local_networks: true,
            proxy: None,
            user_agent: Cow::Borrowed(&defaults.user_agent),
            connect_timeout: defaults.connect_timeout.value,
            read_timeout: defaults.read_timeout.value,
        }
    }
}

pub fn client(settings: &Settings) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();

    if !settings.system_proxy {
        builder = builder.no_proxy();
    }

    if settings.block_local_networks {
        let resolver = Resolver::default();
        builder = builder.dns_resolver(resolver);
    }

    if let Some(proxy) = settings.proxy.clone() {
        debug!("Setting proxy for requests: {:?}", proxy.as_str());
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }

    let http = builder
        .connect_timeout(settings.connect_timeout)
        .read_timeout(settings.read_timeout)
        .user_agent(settings.user_agent.as_ref())
        .redirect(redirect::Policy::none())
        .build()?;
    Ok(http)
}

pub async fn probe_tor_availability() -> Option<Url> {
    // Each individual step must not exceed the timeout
    const TIMEOUT: Duration = Duration::from_millis(200);

    for url in [
        "socks5h://[::1]:9050",
        "socks5h://[::1]:9150",
        "socks5h://127.0.0.1:9050",
        "socks5h://127.0.0.1:9150",
    ] {
        let Ok(url) = Url::parse(url) else { continue };
        let addr = url.authority();
        trace!("Probing Tor availability at {:?}", addr);

        let Ok(Ok(mut socket)) = timeout(TIMEOUT, TcpStream::connect(addr)).await else {
            trace!("Connection failed");
            continue;
        };

        trace!("Connection succeeded, testing socks5 handshake");
        let Ok(Ok(_)) = timeout(TIMEOUT, socket.write_all(b"\x05\x01\x00")).await else {
            trace!("Socks5 handshake failed");
            continue;
        };

        let mut buf = [0u8; 2];
        let Ok(Ok(_)) = timeout(TIMEOUT, socket.read_exact(&mut buf)).await else {
            trace!("Socks5 handshake response failed");
            continue;
        };
        if buf != [0x05, 0x00] {
            trace!("Socks5 handshake response invalid");
            continue;
        }

        debug!("Tor may be available on {:?}", addr);
        return Some(url);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[tokio::test]
    async fn resolver_filters_local_address() {
        let err = Resolver::default()
            .resolve("127.0.0.1".parse().unwrap())
            .await
            .err()
            .expect("local address should be filtered");
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), std::io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn resolver_preserves_non_local_address() {
        let addrs = Resolver::default()
            .resolve("8.8.8.8".parse().unwrap())
            .await
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(addrs, &["8.8.8.8:0".parse().unwrap()]);
    }

    #[tokio::test]
    async fn resolver_resolves_localhost() {
        let err = Resolver::default()
            .resolve("localhost".parse().unwrap())
            .await
            .err()
            .expect("localhost addresses should be filtered");
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), std::io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn resolver_propagates_lookup_errors() {
        let result = Resolver::default()
            .resolve("invalid\0host".parse().unwrap())
            .await;

        assert!(
            result
                .err()
                .expect("lookup should fail")
                .is::<std::io::Error>()
        );
    }

    #[tokio::test]
    async fn reqwest_identifies_dns_errors() {
        let client = client(&Settings {
            system_proxy: false,
            block_local_networks: true,
            ..Default::default()
        })
        .unwrap();
        let url = "http://aaaaa.invalid/";
        let err = client.get(url).send().await.unwrap_err();

        assert!(err.is_dns(), "expected a DNS error, got {err:?}");
    }

    #[tokio::test]
    async fn reqwest_identifies_localhost_error() {
        let client = client(&Settings {
            system_proxy: false,
            block_local_networks: true,
            ..Default::default()
        })
        .unwrap();
        let url = "http://localhost/";
        let err = client.get(url).send().await.unwrap_err();

        assert!(err.is_dns(), "expected a DNS error, got {err:?}");
        let mut source = err.source();
        let io_err = loop {
            let current = source.expect("expected an io::Error in the source chain");
            if let Some(io_err) = current.downcast_ref::<std::io::Error>() {
                break io_err;
            }
            source = current.source();
        };
        assert_eq!(io_err.kind(), std::io::ErrorKind::Other);
        assert_eq!(io_err.to_string(), "no non-local addresses found");
    }
}
