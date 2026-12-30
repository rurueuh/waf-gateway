use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use waf_core::{EngineConfig, Mode, Program};
use waf_dsl::PathException;
use waf_gateway::Limits;

const MIB: usize = 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "waf-gateway",
    version,
    about = "Runs the WAF engine in front of web applications"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Forward-auth service for one application (Traefik, nginx, Envoy)")]
    Authz(AuthzArgs),
    #[command(about = "Forward-auth service shared by several projects, each with its own rules")]
    Shared(SharedArgs),
    #[command(about = "Reverse proxy in front of one upstream")]
    Serve(ServeArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Args)]
struct Common {
    #[arg(help = "extra rule files or directories, added to the embedded rule set")]
    rules: Vec<PathBuf>,
    #[arg(long, help = "do not load the embedded rule set")]
    no_builtin_rules: bool,
    #[arg(long, help = "report what would be blocked, block nothing")]
    monitor: bool,
    #[arg(long, help = "detector confidence that counts as a match, 0 to 100")]
    threshold: Option<u8>,
    #[arg(long, help = "score from which a request is blocked")]
    anomaly: Option<i32>,
    #[arg(long, help = "bytes of the request body that are inspected")]
    max_body: Option<usize>,
    #[arg(long, value_delimiter = ',', help = "rule ids to leave out")]
    disable: Vec<u32>,
    #[arg(long = "except", value_name = "RULE_ID=/path", value_parser = parse_exception)]
    exceptions: Vec<PathException>,
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    #[arg(long, help = "HTML page shown when a request is blocked")]
    block_page: Option<PathBuf>,
}

#[derive(Args)]
struct AuthzArgs {
    #[command(flatten)]
    common: Common,
    #[arg(long, help = "do not inspect the content of binary uploads")]
    allow_binary_uploads: bool,
    #[arg(
        long,
        default_value_t = Limits::one_application().body_budget / MIB,
        help = "MiB of request bodies held at once"
    )]
    body_budget: usize,
    #[arg(
        long,
        default_value_t = Limits::one_application().decode_budget / MIB,
        help = "MiB used at once to decode bodies"
    )]
    decode_budget: usize,
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
}

#[derive(Args)]
struct SharedArgs {
    #[command(flatten)]
    common: Common,
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    #[arg(
        long,
        help = "directory of namespace_<project>.configmap_<name>.tenant.json files"
    )]
    tenants_dir: PathBuf,
    #[arg(
        long,
        default_value = "{tenant}-waf-tenant",
        help = "ConfigMap name of a project"
    )]
    tenant_file: String,
    #[arg(
        long,
        default_value_t = Limits::several_projects().body_budget / MIB,
        help = "MiB of request bodies held at once; one project gets a quarter at most"
    )]
    body_budget: usize,
    #[arg(
        long,
        default_value_t = Limits::several_projects().decode_budget / MIB,
        help = "MiB used at once to decode bodies; one project gets half at most"
    )]
    decode_budget: usize,
    #[arg(
        long,
        default_value_t = 2,
        help = "seconds between two checks of the directory"
    )]
    reload_every: u64,
}

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    common: Common,
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    #[arg(long)]
    upstream: String,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Authz(args) => {
            let engine = args
                .common
                .engine()?
                .with_binary_uploads(args.allow_binary_uploads)
                .with_limits(Limits {
                    body_budget: budget(args.body_budget),
                    decode_budget: budget(args.decode_budget),
                    ..Limits::one_application()
                });
            run(waf_gateway::serve_authz(args.listen, engine))
        }
        Command::Shared(args) => {
            let options = waf_gateway::SharedOptions {
                dir: args.tenants_dir,
                file: args.tenant_file,
                reload_every: Duration::from_secs(args.reload_every.max(1)),
            };
            let base = args.common.engine()?.with_limits(Limits {
                body_budget: budget(args.body_budget),
                decode_budget: budget(args.decode_budget),
                ..Limits::several_projects()
            });
            let engine = waf_gateway::SharedEngine::new(base, options);
            run(waf_gateway::serve_shared(args.listen, engine))
        }
        Command::Serve(args) => {
            init_tracing(args.common.log_format);
            let (_, program) = args.common.compile()?;
            let page = load_block_page(args.common.block_page.as_deref())?;
            let engine =
                waf_gateway::WafEngine::new(program, args.common.config(), args.upstream, page);
            run(waf_gateway::serve(args.listen, engine))
        }
    }
}

fn budget(mib: usize) -> usize {
    mib.clamp(1, 65_536) * MIB
}

fn run(
    service: impl std::future::Future<Output = Result<(), waf_gateway::ProxyError>>,
) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?
        .block_on(service)
        .context("serving")
}

impl Common {
    fn engine(&self) -> Result<waf_gateway::AuthzEngine> {
        init_tracing(self.log_format);
        let (source, program) = self.compile()?;
        let page = load_block_page(self.block_page.as_deref())?;
        Ok(waf_gateway::AuthzEngine::new(
            program,
            source,
            self.config(),
            self.disable.clone(),
            page,
        )
        .with_exceptions(self.exceptions.clone()))
    }

    fn compile(&self) -> Result<(String, Program)> {
        let mut source = if self.no_builtin_rules {
            String::new()
        } else {
            waf_rules::source()
        };
        for path in &self.rules {
            append_source(path, &mut source)?;
        }
        if source.trim().is_empty() {
            anyhow::bail!("no rules loaded");
        }
        let threshold = self.threshold.unwrap_or(waf_parsers::DEFAULT_THRESHOLD) as i64;
        let program = waf_dsl::compile_str_with_exceptions(
            &source,
            threshold,
            &self.disable,
            &self.exceptions,
        )
        .context("compiling ruleset")?;
        Ok((source, program))
    }

    fn config(&self) -> EngineConfig {
        let mut config = EngineConfig::default();
        if self.monitor {
            config.mode = Mode::Monitor;
        }
        if let Some(t) = self.threshold {
            config.detector_threshold = t;
        }
        if let Some(a) = self.anomaly {
            config.anomaly_block_threshold = a;
        }
        if let Some(m) = self.max_body {
            config.max_body_inspect = m;
        }
        config
    }
}

fn append_source(path: &Path, combined: &mut String) -> Result<()> {
    let mut files = vec![path.to_owned()];
    if path.is_dir() {
        files = std::fs::read_dir(path)
            .with_context(|| format!("reading rules directory {}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "waf"))
            .collect();
        files.sort();
    }
    for file in files {
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading rules file {}", file.display()))?;
        combined.push_str(&text);
        combined.push('\n');
    }
    Ok(())
}

fn parse_exception(spec: &str) -> Result<PathException, String> {
    PathException::parse(spec).map_err(|e| e.to_string())
}

fn load_block_page(path: Option<&Path>) -> Result<Option<String>> {
    path.map(|p| {
        std::fs::read_to_string(p).with_context(|| format!("reading block page {}", p.display()))
    })
    .transpose()
}

fn init_tracing(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().flatten_event(true).init(),
    }
}
