use crate::authz::{check, discard, serve_requests, text_response, AuthzEngine, Scope};
use crate::error::ProxyError;
use crate::metrics::{render_all, Metrics};
use crate::proxy::status_response;
use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use hyper::{Request, Response};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use waf_core::{EngineConfig, Program};
use waf_dsl::PathException;

const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TENANT_BODY: usize = 16 * 1024 * 1024;
const PERMIT_BYTES: usize = 1024;
const BUDGET_WAIT: Duration = Duration::from_secs(5);

pub struct SharedOptions {
    pub dir: PathBuf,
    pub file: String,
    pub body_budget: usize,
    pub reload_every: Duration,
}

#[derive(Deserialize, Default, Clone, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TenantConfig {
    #[serde(default)]
    rules: String,
    #[serde(default)]
    disabled: Vec<u32>,
    #[serde(default)]
    exceptions: Vec<String>,
    #[serde(default)]
    max_body: Option<usize>,
    #[serde(default)]
    binary_uploads: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ProgramKey {
    rules: String,
    disabled: Vec<u32>,
    exceptions: Vec<String>,
}

struct Tenant {
    raw: Vec<u8>,
    program: Arc<Program>,
    config: EngineConfig,
    binary_uploads: bool,
    healthy: bool,
}

struct Usage {
    metrics: Metrics,
    budget: Arc<Semaphore>,
}

pub struct SharedEngine {
    base: AuthzEngine,
    options: SharedOptions,
    tenants: RwLock<HashMap<String, Arc<Tenant>>>,
    usage: Mutex<BTreeMap<String, Arc<Usage>>>,
    budget: Arc<Semaphore>,
    tenant_permits: usize,
}

pub fn valid_tenant(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn tenant_of_file(name: &str, file: &str) -> Option<String> {
    let rest = name.strip_prefix("namespace_")?;
    let (tenant, rest) = rest.split_once(".configmap_")?;
    let expected = format!("{}.tenant.json", file.replace("{tenant}", tenant));
    (valid_tenant(tenant) && rest == expected).then(|| tenant.to_owned())
}

fn permits(bytes: usize) -> usize {
    bytes.div_ceil(PERMIT_BYTES)
}

impl SharedEngine {
    pub fn new(base: AuthzEngine, options: SharedOptions) -> Self {
        let total = permits(options.body_budget).max(1);
        Self {
            base,
            budget: Arc::new(Semaphore::new(total)),
            tenant_permits: (total / 4).max(1),
            options,
            tenants: RwLock::new(HashMap::new()),
            usage: Mutex::new(BTreeMap::new()),
        }
    }

    fn usage(&self, tenant: &str) -> Arc<Usage> {
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        usage
            .entry(tenant.to_owned())
            .or_insert_with(|| {
                Arc::new(Usage {
                    metrics: Metrics::default(),
                    budget: Arc::new(Semaphore::new(self.tenant_permits)),
                })
            })
            .clone()
    }

    fn tenant(&self, name: &str) -> Option<Arc<Tenant>> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub fn tenant_count(&self) -> usize {
        self.tenants.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn read_dir(&self) -> std::io::Result<Vec<(String, Option<Vec<u8>>)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.options.dir)? {
            let entry = entry?;
            let Some(tenant) = entry
                .file_name()
                .to_str()
                .and_then(|n| tenant_of_file(n, &self.options.file))
            else {
                continue;
            };
            out.push((tenant, read_config(&entry.path())));
        }
        Ok(out)
    }

    pub fn reload(&self) {
        let files = match self.read_dir() {
            Ok(f) => f,
            Err(err) => {
                tracing::warn!(error = %err, "tenant directory unreadable, configuration kept");
                return;
            }
        };
        let current = self
            .tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let unchanged = files.len() == current.len()
            && files.iter().all(|(name, raw)| {
                current
                    .get(name)
                    .is_some_and(|t| raw.as_ref().is_some_and(|r| *r == t.raw))
            });
        if unchanged {
            return;
        }
        let mut programs: HashMap<ProgramKey, Arc<Program>> = HashMap::new();
        for tenant in current.values().filter(|t| t.healthy) {
            if let Ok(config) = serde_json::from_slice::<TenantConfig>(&tenant.raw) {
                programs.insert(config.key(), tenant.program.clone());
            }
        }
        let mut next = HashMap::with_capacity(files.len());
        for (name, raw) in files {
            let previous = current.get(&name);
            let Some(raw) = raw else {
                if let Some(p) = previous {
                    next.insert(name, p.clone());
                }
                continue;
            };
            if let Some(p) = previous.filter(|p| p.raw == raw) {
                next.insert(name, p.clone());
                continue;
            }
            let tenant = self.load(&name, raw, previous, &mut programs);
            next.insert(name, Arc::new(tenant));
        }
        let count = next.len();
        *self.tenants.write().unwrap_or_else(|e| e.into_inner()) = next;
        tracing::info!(tenants = count, "tenant configuration loaded");
    }

    fn load(
        &self,
        name: &str,
        raw: Vec<u8>,
        previous: Option<&Arc<Tenant>>,
        programs: &mut HashMap<ProgramKey, Arc<Program>>,
    ) -> Tenant {
        let loaded = serde_json::from_slice::<TenantConfig>(&raw)
            .map_err(|e| e.to_string())
            .and_then(|c| {
                let program = self.compile(&c.key(), programs)?;
                Ok((program, self.config_of(&c), c.binary_uploads))
            });
        match loaded {
            Ok((program, config, binary_uploads)) => Tenant {
                raw,
                program,
                config,
                binary_uploads,
                healthy: true,
            },
            Err(error) => {
                if let Some(p) = previous {
                    tracing::error!(
                        project = name,
                        error,
                        "invalid configuration, last good one kept"
                    );
                    return Tenant {
                        raw,
                        program: p.program.clone(),
                        config: p.config,
                        binary_uploads: p.binary_uploads,
                        healthy: false,
                    };
                }
                tracing::error!(
                    project = name,
                    error,
                    "invalid configuration, custom rules left out"
                );
                let config = serde_json::from_slice::<TenantConfig>(&raw).unwrap_or_default();
                let without_rules = ProgramKey {
                    rules: String::new(),
                    ..config.key()
                };
                Tenant {
                    raw,
                    program: self
                        .compile(&without_rules, programs)
                        .unwrap_or_else(|_| self.base.program_arc()),
                    config: self.config_of(&config),
                    binary_uploads: config.binary_uploads,
                    healthy: false,
                }
            }
        }
    }

    fn compile(
        &self,
        key: &ProgramKey,
        programs: &mut HashMap<ProgramKey, Arc<Program>>,
    ) -> Result<Arc<Program>, String> {
        if key.rules.trim().is_empty() && key.disabled.is_empty() && key.exceptions.is_empty() {
            return Ok(self.base.program_arc());
        }
        if let Some(p) = programs.get(key) {
            return Ok(p.clone());
        }
        let exceptions = key
            .exceptions
            .iter()
            .map(|e| PathException::parse(e).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let program = self
            .base
            .compile_for(&key.rules, &key.disabled, &exceptions)
            .map_err(|e| e.to_string())?;
        let program = Arc::new(program);
        programs.insert(key.clone(), program.clone());
        Ok(program)
    }

    fn config_of(&self, c: &TenantConfig) -> EngineConfig {
        let mut config = self.base.config();
        if let Some(max) = c.max_body {
            config.max_body_inspect = max.min(MAX_TENANT_BODY);
        }
        config
    }

    async fn reserve(
        &self,
        usage: &Usage,
        need: usize,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let need = permits(need).min(self.tenant_permits) as u32;
        let own = usage.budget.clone().acquire_many_owned(need);
        let wait = async {
            let own = own.await.ok()?;
            let all = self.budget.clone().acquire_many_owned(need).await.ok()?;
            Some((own, all))
        };
        tokio::time::timeout(BUDGET_WAIT, wait).await.ok()?
    }

    async fn check(&self, name: &str, mode: &str, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let tenant = self.tenant(name);
        let (program, config) = match &tenant {
            Some(t) => (t.program.clone(), t.config),
            None => (self.base.program_arc(), self.base.config()),
        };
        let usage = if tenant.is_some() {
            self.usage(name)
        } else {
            self.usage("unknown")
        };
        let expected = req
            .body()
            .size_hint()
            .upper()
            .map_or(config.max_body_inspect, |n| {
                (n as usize).min(config.max_body_inspect)
            });
        let _held = if expected == 0 {
            None
        } else {
            match self.reserve(&usage, expected).await {
                Some(held) => Some(held),
                None => {
                    tracing::warn!(project = name, bytes = expected, "body budget exhausted");
                    discard(req.into_body(), config.max_body_inspect).await;
                    return status_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "{\"error\":\"overloaded\"}\n",
                    );
                }
            }
        };
        let scope = Scope {
            program: &program,
            config,
            metrics: &usage.metrics,
            block_page: self.base.block_page(),
            project: Some(name),
            binary_uploads: tenant.as_ref().is_some_and(|t| t.binary_uploads),
        };
        check(scope, mode, req).await
    }

    fn render_metrics(&self) -> String {
        let usage: Vec<(String, Arc<Usage>)> = self
            .usage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut out = render_all(
            usage
                .iter()
                .map(|(name, u)| (Some(name.as_str()), &u.metrics)),
        );
        out.push_str("# HELP waf_tenant_config_ok 1 when the configuration of the project is in use, 0 when it was rejected.\n");
        out.push_str("# TYPE waf_tenant_config_ok gauge\n");
        let tenants = self.tenants.read().unwrap_or_else(|e| e.into_inner());
        let mut states: Vec<(&String, bool)> =
            tenants.iter().map(|(k, v)| (k, v.healthy)).collect();
        states.sort();
        for (name, ok) in states {
            let _ = writeln!(
                out,
                "waf_tenant_config_ok{{project=\"{name}\"}} {}",
                u8::from(ok)
            );
        }
        out
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = req.uri().path().to_owned();
        match (req.method(), path.as_str()) {
            (&Method::GET, "/healthz") => return text_response(StatusCode::OK, "ok\n"),
            (&Method::GET, "/metrics") => {
                return text_response(StatusCode::OK, &self.render_metrics())
            }
            _ => {}
        }
        if let Some((name, mode)) = path
            .strip_prefix("/check/")
            .and_then(|rest| rest.split_once('/'))
        {
            if valid_tenant(name) {
                return self.check(name, mode, req).await;
            }
        }
        status_response(StatusCode::NOT_FOUND, "{\"error\":\"not found\"}\n")
    }
}

impl TenantConfig {
    fn key(&self) -> ProgramKey {
        ProgramKey {
            rules: self.rules.clone(),
            disabled: self.disabled.clone(),
            exceptions: self.exceptions.clone(),
        }
    }
}

fn read_config(path: &Path) -> Option<Vec<u8>> {
    if std::fs::metadata(path).ok()?.len() > MAX_CONFIG_BYTES {
        tracing::warn!(file = %path.display(), "tenant configuration too large");
        return None;
    }
    std::fs::read(path).ok()
}

pub async fn serve_shared(addr: SocketAddr, engine: SharedEngine) -> Result<(), ProxyError> {
    let engine = Arc::new(engine);
    engine.reload();
    let watcher = engine.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(watcher.options.reload_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let engine = watcher.clone();
            if tokio::task::spawn_blocking(move || engine.reload())
                .await
                .is_err()
            {
                tracing::error!("reload of the tenant configuration crashed");
            }
        }
    });
    tracing::info!(listen = %addr, tenants = engine.tenant_count(), "waf-gateway shared mode listening");
    serve_requests(addr, move |req| {
        let engine = engine.clone();
        async move { engine.handle(req).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_core::{Decision, ExecutionContext, RequestView};

    const BASE: &str = r#"
        rule "marker" { id 942100 phase uri when path contains "attack" { block } }
    "#;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("waf-shared-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, tenant: &str, text: &str) {
            let file = format!("namespace_{tenant}.configmap_{tenant}-waf-tenant.tenant.json");
            std::fs::write(self.0.join(file), text).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn engine(dir: &TempDir) -> SharedEngine {
        let base = AuthzEngine::new(
            waf_dsl::compile_str(BASE).unwrap(),
            BASE.to_owned(),
            EngineConfig::default(),
            Vec::new(),
            None,
        );
        SharedEngine::new(
            base,
            SharedOptions {
                dir: dir.0.clone(),
                file: "{tenant}-waf-tenant".to_owned(),
                body_budget: 64 * 1024,
                reload_every: Duration::from_secs(1),
            },
        )
    }

    fn blocks(engine: &SharedEngine, tenant: &str, path: &'static str) -> bool {
        let tenant = engine.tenant(tenant).unwrap();
        let view = RequestView::builder()
            .method(Bytes::from_static(b"GET"))
            .target(Bytes::from_static(path.as_bytes()))
            .build();
        let ctx = ExecutionContext::new(view, tenant.config);
        tenant.program.evaluate(&ctx).decision == Decision::Block
    }

    #[test]
    fn each_project_has_its_own_rules() {
        let dir = TempDir::new("own");
        dir.write(
            "alpha",
            r#"{"rules":"rule \"mine\" { id 1000001 when path == \"/private\" { block } }"}"#,
        );
        dir.write("beta", r#"{"disabled":[942100],"maxBody":999}"#);
        dir.write("gamma", r#"{"exceptions":["942100=/docs"]}"#);
        dir.write("delta", "{}");
        let e = engine(&dir);
        e.reload();
        assert!(blocks(&e, "alpha", "/private") && blocks(&e, "alpha", "/attack"));
        assert!(!blocks(&e, "beta", "/private") && !blocks(&e, "beta", "/attack"));
        assert_eq!(e.tenant("beta").unwrap().config.max_body_inspect, 999);
        assert!(!blocks(&e, "gamma", "/docs/attack") && blocks(&e, "gamma", "/x/attack"));
        assert!(Arc::ptr_eq(
            &e.tenant("delta").unwrap().program,
            &e.base.program_arc()
        ));
    }

    #[test]
    fn a_broken_configuration_keeps_the_last_good_one() {
        let dir = TempDir::new("broken");
        dir.write(
            "alpha",
            r#"{"rules":"rule \"mine\" { id 1000001 when path == \"/private\" { block } }"}"#,
        );
        let e = engine(&dir);
        e.reload();
        for bad in ["{\"rules\":\"rul", r#"{"rules":"rule nonsense"}"#, ""] {
            dir.write("alpha", bad);
            e.reload();
            assert!(blocks(&e, "alpha", "/private"));
            assert!(e
                .render_metrics()
                .contains("waf_tenant_config_ok{project=\"alpha\"} 0"));
        }
        dir.write("alpha", "{}");
        e.reload();
        assert!(!blocks(&e, "alpha", "/private") && blocks(&e, "alpha", "/attack"));
        assert!(e
            .render_metrics()
            .contains("waf_tenant_config_ok{project=\"alpha\"} 1"));
    }

    #[test]
    fn a_project_that_starts_broken_still_gets_the_base_rules() {
        let dir = TempDir::new("start");
        dir.write(
            "alpha",
            r#"{"rules":"rule nonsense","exceptions":["942100=/docs"]}"#,
        );
        dir.write("beta", "not json");
        let e = engine(&dir);
        e.reload();
        assert!(blocks(&e, "alpha", "/attack") && !blocks(&e, "alpha", "/docs/attack"));
        assert!(blocks(&e, "beta", "/attack"));
    }

    #[test]
    fn an_unreadable_directory_keeps_the_configuration() {
        let dir = TempDir::new("gone");
        dir.write("alpha", r#"{"disabled":[942100]}"#);
        let e = engine(&dir);
        e.reload();
        std::fs::remove_dir_all(&dir.0).unwrap();
        e.reload();
        assert!(!blocks(&e, "alpha", "/attack"));
    }

    #[test]
    fn the_project_comes_from_the_namespace_only() {
        let f = "{tenant}-waf-tenant";
        assert_eq!(
            tenant_of_file("namespace_shop.configmap_shop-waf-tenant.tenant.json", f).as_deref(),
            Some("shop")
        );
        for name in [
            "namespace_evil.configmap_shop-waf-tenant.tenant.json",
            "namespace_shop.configmap_other.tenant.json",
            "namespace_shop.configmap_shop-waf-tenant.json",
            "namespace_shop.configmap_shop-waf-tenant.tenant.json.tmp",
            "namespace_..configmap_.-waf-tenant.tenant.json",
            "shop-waf-tenant.tenant.json",
        ] {
            assert_eq!(tenant_of_file(name, f), None, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_project_cannot_take_the_memory_of_the_others() {
        let dir = TempDir::new("budget");
        let e = engine(&dir);
        let noisy = e.usage("noisy");
        let quiet = e.usage("quiet");
        let held = e.reserve(&noisy, 16 * 1024).await;
        assert!(held.is_some());
        assert!(e.reserve(&noisy, 1024).await.is_none());
        assert!(e.reserve(&quiet, 16 * 1024).await.is_some());
        drop(held);
        assert!(e.reserve(&noisy, 1024 * 1024).await.is_some());
    }

    #[test]
    fn binary_uploads_are_a_choice_of_each_project() {
        let dir = TempDir::new("uploads");
        dir.write("shop", r#"{"binaryUploads": true}"#);
        dir.write("blog", "{}");
        let engine = engine(&dir);
        engine.reload();
        assert!(engine.tenant("shop").unwrap().binary_uploads);
        assert!(!engine.tenant("blog").unwrap().binary_uploads);
    }
}
