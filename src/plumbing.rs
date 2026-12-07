use crate::args::{Args, Plumbing};
use crate::config::Config;
use crate::dns;
use crate::errors::*;
use crate::http;
use crate::rules::{Authorizer, Conclusion, Destination};
use clap::CommandFactory;
use domain::base::Rtype;
use domain::rdata::Https;
use ohttp::KeyConfig;
use std::io::{self, IsTerminal, Write};
use url::Url;

pub async fn run(args: &Plumbing) -> Result<()> {
    match args {
        Plumbing::CheckDns(dns) => {
            let resolver = dns::Resolver::new().await;

            for name in &dns.names {
                match resolver.probe_ohttp(name).await? {
                    Some(true) => info!("Found HTTPS DNS records WITH ohttp discovery: {name:?}"),
                    Some(false) => {
                        info!("Found HTTPS DNS records WITHOUT ohttp discovery: {name:?}")
                    }
                    None => info!("Missing HTTPS DNS records: {name:?}"),
                }
            }
        }
        Plumbing::QueryHttpsRr(query) => {
            let resolver = dns::Resolver::new().await;
            for name in &query.names {
                let answer = resolver.query(name, Rtype::HTTPS).await?;
                let answer = answer.answer()?;

                for record in answer.limit_to::<Https<_, _>>().flatten() {
                    let text = record.data().to_string();
                    debug!("Found HTTPS record: {name:?} => {text:?}");

                    let value = record.data().params();
                    println!("{value}");
                }
            }
        }
        Plumbing::FetchKeyConfig(fetch) => {
            let mut http = http::Settings {
                block_local_networks: false,
                ..Default::default()
            };

            let url = fetch.gateway.to_url();
            let url = Url::parse(&url).with_context(|| format!("Failed to parse url: {url:?}"))?;

            // Skip automatic proxy if the request is unencrypted http, or the URL is to an IP address (no domain)
            let skip_proxy = fetch.skip_proxy || url.scheme() == "http" || url.domain().is_none();

            if !skip_proxy && let Some(proxy) = http::probe_tor_availability().await {
                http.proxy = Some(proxy);
            }

            let http = http::client(&http)?;

            debug!("Fetching key config from gateway: {:?}", url.as_str());
            let bytes = http
                .get(url.clone())
                .send()
                .await
                .with_context(|| format!("Failed to send http request: {:?}", url.as_str()))?
                .error_for_status()
                .with_context(|| format!("Received http error: {:?}", url.as_str()))?
                .bytes()
                .await
                .with_context(|| format!("Failed to read response body: {:?}", url.as_str()))?;

            let keys = KeyConfig::decode_list(&bytes).with_context(|| {
                format!("Failed to decode ohttp key config: {:?}", url.as_str())
            })?;

            info!("Gateway provided {} key(s)", keys.len());
            for key in &keys {
                info!("- {key:?}");
            }

            let mut stdout = io::stdout();
            if stdout.is_terminal() {
                warn!("Refusing to print binary to terminal, pipe stdout to file or `hexdump -C`");
            } else {
                stdout.write_all(&bytes)?;
            }
        }
        Plumbing::TraceRules(trace) => {
            let config = Config::load(&trace.config.path).await?;
            let dest = Destination::parse(&trace.destination)
                .with_context(|| format!("Invalid destination: {:?}", trace.destination))?;

            let resolver = dns::Resolver::new().await;
            let mut auth = Authorizer::new(&resolver);

            for (i, rule) in config.allowed.iter().enumerate() {
                let conclusion = auth.check(&dest, rule).await?;

                match conclusion {
                    Conclusion::Allowed(dest) => {
                        info!("Request for host {:?} allowed by rule #{i}", dest.host);
                        return Ok(());
                    }
                    Conclusion::Denied => {
                        info!("Request for host {:?} denied by rule #{i}", dest.host);
                        return Ok(());
                    }
                    Conclusion::HostMismatch => {
                        info!("Skipping rule #{i}: host mismatched");
                    }
                    Conclusion::OhttpDiscoveryFailed => {
                        info!("Skipping rule #{i}: ohttp discovery failed");
                    }
                    Conclusion::PathRejected => {
                        info!("Skipping rule #{i}: custom path rejected");
                    }
                }
            }

            info!("Refusing request for host {:?}, no rule matched", dest.host);
        }
        Plumbing::DumpConfig(dump) => {
            let config = Config::load(&dump.config.path).await?;
            println!("{config:#?}");
        }
        Plumbing::Completions(completions) => {
            clap_complete::generate(
                completions.shell,
                &mut Args::command(),
                "ocloak",
                &mut io::stdout(),
            );
        }
    }

    Ok(())
}
