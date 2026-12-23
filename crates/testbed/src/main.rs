mod attack;
mod backend;
mod benign;
mod client;
mod sqli;
mod sqltoy;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "waf-gateway-testbed",
    version,
    about = "Deliberately vulnerable backend and attack suite for exercising the WAF"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Backend {
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: String,
    },
    Attack {
        #[arg(long, default_value = "http://127.0.0.1:9000")]
        direct: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        waf: String,
        #[arg(long)]
        verbose: bool,
    },
    Client {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        waf: String,
        #[arg(long)]
        verbose: bool,
    },
    Sqli {
        #[arg(long, default_value = "http://127.0.0.1:9000")]
        direct: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        waf: String,
        #[arg(long)]
        verbose: bool,
    },
    Benign {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        waf: String,
        #[arg(long)]
        verbose: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;

    match cli.command {
        Command::Backend { listen } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            let addr = listen
                .parse()
                .with_context(|| format!("invalid listen address '{listen}'"))?;
            runtime.block_on(backend::run(addr)).context("backend")?;
        }
        Command::Attack {
            direct,
            waf,
            verbose,
        } => {
            gate(
                "attack",
                runtime.block_on(attack::run(&direct, &waf, verbose)),
            );
        }
        Command::Client { waf, verbose } => {
            gate("client", runtime.block_on(client::run(&waf, verbose)));
        }
        Command::Sqli {
            direct,
            waf,
            verbose,
        } => {
            gate("sqli", runtime.block_on(sqli::run(&direct, &waf, verbose)));
        }
        Command::Benign { waf, verbose } => {
            gate("benign", runtime.block_on(benign::run(&waf, verbose)));
        }
    }
    Ok(())
}

fn gate(suite: &str, failures: usize) {
    if failures > 0 {
        eprintln!("{suite}: {failures} gate failure(s) -> FAIL");
        std::process::exit(1);
    }
    println!("  {suite}: gate clean");
}
