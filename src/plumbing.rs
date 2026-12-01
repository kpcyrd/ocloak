use crate::args::{Args, Plumbing};
use crate::config::Config;
use crate::dns;
use crate::errors::*;
use crate::rules::{Authorizer, Conclusion, Destination};
use clap::CommandFactory;
use domain::base::Rtype;
use domain::rdata::Https;
use std::io;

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
        Plumbing::TraceRules(trace) => {
            let config = Config::load(&trace.config).await?;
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
