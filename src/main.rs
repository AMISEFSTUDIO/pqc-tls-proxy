use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use pqc_tls_proxy::crypto::IdentityBundle;
use pqc_tls_proxy::proxy::{run_client, run_server, ClientConfig, ServerConfig};

#[derive(Parser)]
#[command(
    name = "pqc-tls-proxy",
    version,
    about = "Post-Quantum Hybrid Encrypted Reverse Proxy & Tunnel (X25519 + ML-KEM-768, ML-DSA-65 + Ed25519)",
    author = "AMISEF"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a hybrid Ed25519 + ML-DSA-65 identity keypair
    Keygen {
        /// Output JSON file path for the identity bundle
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Start the PQC tunnel server (terminates PQC tunnel and forwards to upstream)
    Server {
        /// Listen address for incoming PQC tunnel connections (e.g. 0.0.0.0:9443)
        #[arg(short, long)]
        listen: SocketAddr,
        /// Upstream plaintext/local service address (e.g. 127.0.0.1:8080)
        #[arg(short, long)]
        upstream: SocketAddr,
        /// Path to server identity JSON file
        #[arg(short, long)]
        identity: PathBuf,
        /// Optional trusted client fingerprint for mutual auth pinning
        #[arg(long)]
        trust_client: Option<String>,
    },
    /// Start the PQC tunnel client (listens locally and tunnels to remote PQC server)
    Client {
        /// Local listen address for applications (e.g. 127.0.0.1:8443)
        #[arg(short, long)]
        listen: SocketAddr,
        /// Remote PQC tunnel server address (e.g. 127.0.0.1:9443)
        #[arg(short, long)]
        remote: SocketAddr,
        /// Path to client identity JSON file
        #[arg(short, long)]
        identity: PathBuf,
        /// Optional trusted server fingerprint for server pinning
        #[arg(long)]
        trust_server: Option<String>,
    },
    /// Print the fingerprint of an identity JSON file
    Fingerprint {
        /// Path to identity JSON file
        #[arg(short, long)]
        identity: PathBuf,
    },
}

fn load_identity(path: &PathBuf) -> Result<IdentityBundle> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read identity file {}", path.display()))?;
    serde_json::from_str(&raw).context("failed to parse identity JSON")
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out } => {
            let bundle = IdentityBundle::generate()?;
            let fp = bundle.public.fingerprint()?;
            let json = serde_json::to_string_pretty(&bundle)?;
            fs::write(&out, json)
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!("Generated hybrid Ed25519 + ML-DSA-65 identity at {}", out.display());
            println!("Fingerprint: {fp}");
        }
        Commands::Fingerprint { identity } => {
            let bundle = load_identity(&identity)?;
            println!("{}", bundle.public.fingerprint()?);
        }
        Commands::Server {
            listen,
            upstream,
            identity,
            trust_client,
        } => {
            let id = Arc::new(load_identity(&identity)?);
            println!(
                "[pqc-server] listening on {listen} -> upstream {upstream} (fp={})",
                id.public.fingerprint()?
            );
            run_server(ServerConfig {
                listen_addr: listen,
                upstream_addr: upstream,
                identity: id,
                trusted_client_fingerprint: trust_client,
            })
            .await?;
        }
        Commands::Client {
            listen,
            remote,
            identity,
            trust_server,
        } => {
            let id = Arc::new(load_identity(&identity)?);
            println!(
                "[pqc-client] listening on {listen} -> remote {remote} (fp={})",
                id.public.fingerprint()?
            );
            run_client(ClientConfig {
                listen_addr: listen,
                remote_proxy_addr: remote,
                identity: id,
                trusted_server_fingerprint: trust_server,
            })
            .await?;
        }
    }

    Ok(())
}
