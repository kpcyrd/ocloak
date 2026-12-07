use clap::{ArgAction, Parser};
use clap_complete::Shell;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Parser)]
#[command(version)]
pub struct Args {
    /// Increase logging output (can be used multiple times)
    #[arg(short, long, global = true, action(ArgAction::Count))]
    pub verbose: u8,
    #[command(subcommand)]
    pub subcommand: Subcommand,
}

#[derive(Debug, Parser)]
pub enum Subcommand {
    /// Run the daemon process
    Daemon(Daemon),
    /// Utilities for debugging and diagnostics (unstable interface)
    #[command(subcommand)]
    Plumbing(Plumbing),
}

#[derive(Debug, Parser)]
pub struct Config {
    /// Path to the configuration file
    #[arg(short = 'c', long = "config")]
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Gateway {
    Host(String),
    Url(String),
}

impl Gateway {
    pub fn to_url(&self) -> String {
        match self {
            Gateway::Host(host) => format!("https://{}/.well-known/ohttp-gateway", host),
            Gateway::Url(url) => url.clone(),
        }
    }
}

impl FromStr for Gateway {
    type Err = !;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.contains('/') {
            Ok(Gateway::Url(s.to_string()))
        } else {
            Ok(Gateway::Host(s.to_string()))
        }
    }
}

#[derive(Debug, Parser)]
pub struct Daemon {
    /// The address to bind the daemon to
    #[arg(short = 'B', long, env = "BIND_ADDR")]
    pub bind_addr: Option<SocketAddr>,
    #[command(flatten)]
    pub config: Config,
}

#[derive(Debug, Parser)]
pub enum Plumbing {
    /// Check DNS records for RFC 9540 OHTTP discovery
    CheckDns(CheckDns),
    /// Query and print HTTPS RR for the given names
    QueryHttpsRr(QueryHttpsRr),
    /// Fetch the OHTTP gateway key configuration
    FetchKeyConfig(FetchKeyConfig),
    /// Trace the rules applying to a given destination
    TraceRules(TraceRules),
    /// Dump the current configuration
    DumpConfig(DumpConfig),
    /// Generate shell completions
    Completions(Completions),
}

#[derive(Debug, Parser)]
pub struct CheckDns {
    #[arg(required = true)]
    pub names: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct QueryHttpsRr {
    #[arg(required = true)]
    pub names: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct FetchKeyConfig {
    /// URL of the OHTTP gateway endpoint
    pub gateway: Gateway,
    /// Don't probe for Tor availability, still use system proxy if set
    #[arg(long)]
    pub skip_proxy: bool,
}

#[derive(Debug, Parser)]
pub struct TraceRules {
    #[command(flatten)]
    pub config: Config,
    /// The destination, e.g. example.com or example.com/foo/bar
    pub destination: String,
}

#[derive(Debug, Parser)]
pub struct DumpConfig {
    #[command(flatten)]
    pub config: Config,
}

#[derive(Debug, Parser)]
pub struct Completions {
    pub shell: Shell,
}
