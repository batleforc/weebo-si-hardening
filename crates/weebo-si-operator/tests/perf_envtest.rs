//! The operator's resource budget (RFC 0012 *Future work*): the release-built `controller` role,
//! run as the real binary against a real ephemeral apiserver, asked to bring a fleet of workspace
//! namespaces under `network-profiles`, and measured from the outside.
//!
//! Why the binary and not `weebo_si_controller::run` in-process: what the budget is about — the
//! resident memory of the process a Deployment runs, the CPU it burns idle, the time from start to
//! `/readyz` — is a property of that process, not of a test harness sharing its heap and its
//! runtime. Why not `weebo-kit-perf`: it judges the kit's reconcile metrics, which our loops do not
//! emit, and runs on `weebo-kit-testkit` (Go and `libclang` at build) — see RFC 0012's *Changelog*.
//!
//! What it measures, in order:
//!
//! 1. **Start** — spawn to `/readyz` answering 200: every watch has listed once.
//! 2. **Convergence** — `PERF_NAMESPACES` workspace namespaces are created; for each, the time
//!    until its `weebo-base` NetworkPolicy exists. p50, p99, max, and the whole fleet's wall time.
//! 3. **Idle** — `PERF_IDLE_SECONDS` with nothing changing: the CPU the process burns doing
//!    nothing, which on a real cluster it does all day.
//! 4. **Memory** — peak (`VmHWM`) and resident after idle (`VmRSS`), from `/proc`.
//!
//! Every figure lands in a Markdown table (stdout, and `GITHUB_STEP_SUMMARY` when set), then is
//! judged against its budget. A budget is an env var (`PERF_BUDGET_*`) with a default: the defaults
//! are the margin the nightly runs set, written down in `docs/operator-performance.md` — tighten
//! them there and here together.
//!
//! A second case, RFC 0017's *Capacity*: the in-process cost of admitting one pod with 10 images
//! under 64 `imageRewrite` rules — the `/mutate/v1/pods` work (extraction, rewrite, patch) and
//! then `image-policy`'s judgement of the rewritten names, through the same `registries()` the
//! webhook role builds. No apiserver: the network hop is the webhook's `timeoutSeconds`' business,
//! and what this RFC added is the CPU on each side of it.
//!
//! A third, RFC 0019's *Capacity*: what `devfile-contract` adds to `/mutate/v1alpha1/devworkspaces`
//! — extraction, evaluation over 64 `deniedParents` and a 4 KiB `che.eclipse.org/devfile`, the
//! patch of its two annotations. The budget is the RFC's: p99 grows by under 1 ms.
//!
//! A fourth, RFC 0018's *Capacity*: one walk of a DWO workspace pod (one init container, four
//! containers) on `/mutate/v1/pods/identity` (extraction, rewrite, patch) and on
//! `/validate/v1/pods/identity` (the rewritten pod judged). Measured, no budget, like the
//! `/mutate/v1/pods` rows.
//!
//! Run with `task envtest:operator-perf`; the `Operator perf` workflow runs it nightly. It is in
//! the `envtest` feature, but in no suite list: a debug build measures the wrong binary.

#![cfg(feature = "envtest")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    missing_docs,
    reason = "an integration test's assertions ARE its documentation; a failed expect/panic is the test failing"
)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::DynamicObject;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::{CustomResourceExt, ResourceExt};
use weebo_si_chassis::port::dwoc_catalog::testing::FakeDwocCatalog;
use weebo_si_chassis::port::feature_gate::testing::FakeFeatureGate;
use weebo_si_chassis::port::namespace_view::testing::FakeNamespaceView;
use weebo_si_chassis::{AdmitOutcome, NamespaceFacts, admit};
use weebo_si_crd::{
    FeatureMode, ImagePolicyConfig, ImageRewriteConfig, NamespaceName, WeeboSiConfig, WeeboSiTeam,
    WeeboSiUser,
};
use weebo_si_envtest_support::{EnvTest, free_port};
use weebo_si_image_policy::port::{ImagePolicyObserver, Resource};
use weebo_si_image_policy::{LoadedRewrite, VariableName, VariableResult, VariableValues};
use weebo_si_image_policy_adapters::{
    pod_images_from_object, registries, rewrite_images_from_object,
};
use weebo_si_webhook::render::render_patch;

const OPERATOR_NAMESPACE: &str = "weebo-si-hardening";
const MANAGED_BY: &str = "hardening.weebo.io/managed-by=weebo-si-operator";

/// The upstream CRDs the controller's watches list at start. `route.openshift.io` is left out on
/// purpose: its presence switches endpoint-auth to the OpenShift dialect, which is not the cluster
/// this budget describes.
const FIXTURES: [&str; 5] = [
    include_str!("../../weebo-si-envtest-support/fixtures/devworkspace-crd.yaml"),
    include_str!("../../weebo-si-envtest-support/fixtures/devworkspaceoperatorconfig-crd.yaml"),
    include_str!("../../weebo-si-envtest-support/fixtures/kubearmorpolicy-crd.yaml"),
    include_str!("../../weebo-si-envtest-support/fixtures/application-crd.yaml"),
    include_str!("../../weebo-si-envtest-support/fixtures/authentikuser-crd.yaml"),
];

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

async fn install_crds(client: kube::Client) {
    let crds: Api<CustomResourceDefinition> = Api::all(client);
    let mut all: Vec<CustomResourceDefinition> =
        vec![WeeboSiConfig::crd(), WeeboSiTeam::crd(), WeeboSiUser::crd()];
    all.extend(
        FIXTURES
            .iter()
            .map(|yaml| serde_yaml_bw::from_str(yaml).expect("the fixture should parse")),
    );
    for crd in &all {
        crds.patch(
            &crd.name_any(),
            &PatchParams::apply("perf").force(),
            &Patch::Apply(crd),
        )
        .await
        .expect("CRD install");
    }
    for crd in &all {
        let name = crd.name_any();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let established = crds
                .get(&name)
                .await
                .ok()
                .and_then(|crd| crd.status)
                .and_then(|status| status.conditions)
                .is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|c| c.type_ == "Established" && c.status == "True")
                });
            if established {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the CRD {name} never became established"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

async fn apply<K>(api: &Api<K>, name: &str, object: serde_json::Value)
where
    K: kube::Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    api.patch(
        name,
        &PatchParams::apply("perf").force(),
        &Patch::Apply(object),
    )
    .await
    .unwrap_or_else(|err| panic!("apply {name}: {err}"));
}

/// The operator namespace, the baseline template, and a singleton putting every labelled workspace
/// namespace under `network-profiles` in `Enforce`, with the canary off (envtest runs no pods).
async fn configure(client: kube::Client) {
    let namespaces: Api<Namespace> = Api::all(client.clone());
    apply(
        &namespaces,
        OPERATOR_NAMESPACE,
        serde_json::json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": OPERATOR_NAMESPACE } }),
    )
    .await;
    let templates: Api<NetworkPolicy> = Api::namespaced(client.clone(), OPERATOR_NAMESPACE);
    apply(
        &templates,
        "perf-base",
        serde_json::json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "perf-base", "namespace": OPERATOR_NAMESPACE },
            "spec": {
                "podSelector": { "matchLabels": { "perf.weebo.io/template": "never-matches" } },
                "policyTypes": ["Egress"],
                "egress": [{ "ports": [{ "protocol": "UDP", "port": 53 }, { "protocol": "TCP", "port": 53 }] }],
            },
        }),
    )
    .await;
    let configs: Api<WeeboSiConfig> = Api::all(client);
    apply(
        &configs,
        "cluster",
        serde_json::json!({
            "apiVersion": "hardening.weebo.io/v1alpha1",
            "kind": "WeeboSiConfig",
            "metadata": { "name": "cluster" },
            "spec": { "features": { "networkProfiles": {
                "mode": "Enforce",
                "namespaceSelector": { "matchExpressions": [
                    { "key": "hardening.weebo.io/workspace-namespace", "operator": "Exists" },
                ] },
                "catalog": [{
                    "key": "base",
                    "variants": [{ "backend": "NetworkPolicy",
                                   "templateRef": { "name": "perf-base", "namespace": OPERATOR_NAMESPACE } }],
                }],
                "baseline": "base",
                "onNotGranted": "Deny",
                "enforcement": { "backend": "NetworkPolicy", "canary": { "enabled": false, "intervalSeconds": 300 } },
            } } },
        }),
    )
    .await;
}

/// A kubeconfig for the binary: the same apiserver and admin token the suite's own client uses.
fn write_kubeconfig(dir: &Path, env_test: &EnvTest) -> std::path::PathBuf {
    let path = dir.join("kubeconfig");
    let config = format!(
        "apiVersion: v1
kind: Config
clusters:
- name: envtest
  cluster: {{ server: \"{}\", insecure-skip-tls-verify: true }}
users:
- name: admin
  user: {{ token: \"{}\" }}
contexts:
- name: envtest
  context: {{ cluster: envtest, user: admin }}
current-context: envtest
",
        env_test.url(),
        env_test.token()
    );
    std::fs::write(&path, config).expect("write the kubeconfig");
    path
}

/// The controller process, killed when dropped so a failed assertion never leaks it.
struct Controller {
    child: Child,
    log: std::path::PathBuf,
}

impl Controller {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A plain HTTP/1.0 GET against the health address: status code and body. No client crate for a
/// loopback probe the binary serves itself.
fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let status = response.split_whitespace().nth(1)?.parse().ok()?;
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Some((status, body))
}

/// `/proc/<pid>/status` fields in kibibytes (`VmRSS`, `VmHWM`).
fn proc_status_kib(pid: u32, field: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// User plus system CPU time the process has consumed, in seconds.
fn cpu_seconds(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // Fields after the parenthesised command name, which may itself hold spaces.
    let fields: Vec<&str> = stat
        .rsplit_once(") ")
        .map(|(_, rest)| rest.split_whitespace().collect())
        .unwrap_or_default();
    // utime and stime are fields 14 and 15 of the whole line: 11 and 12 after the name.
    let ticks: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0)
        + fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    ticks as f64 / clock_ticks()
}

fn clock_ticks() -> f64 {
    Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(100.0)
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

struct Row {
    what: &'static str,
    measured: String,
    budget: String,
    within: bool,
}

#[tokio::test(flavor = "multi_thread")]
async fn the_controller_brings_a_fleet_under_network_profiles_within_its_budget() {
    let Some(env_test) = EnvTest::try_start().await else {
        return;
    };
    if cfg!(debug_assertions) {
        panic!(
            "the budget describes the release binary — run with `cargo test --release` (task envtest:operator-perf)"
        );
    }
    let fleet: usize = env_or("PERF_NAMESPACES", 300);
    let idle = Duration::from_secs(env_or("PERF_IDLE_SECONDS", 30));
    let budget_start = Duration::from_secs_f64(env_or("PERF_BUDGET_START_SECONDS", 5.0));
    let budget_p99 = Duration::from_secs_f64(env_or("PERF_BUDGET_P99_SECONDS", 2.0));
    let budget_fleet = Duration::from_secs_f64(env_or("PERF_BUDGET_FLEET_SECONDS", 15.0));
    let budget_idle_millicores: f64 = env_or("PERF_BUDGET_IDLE_MILLICORES", 10.0);
    let budget_peak_mib: f64 = env_or("PERF_BUDGET_PEAK_MIB", 96.0);
    let budget_rss_mib: f64 = env_or("PERF_BUDGET_RSS_MIB", 64.0);

    let client = env_test.client().expect("client should build");
    install_crds(client.clone()).await;
    configure(client.clone()).await;

    let workdir = tempfile::tempdir().expect("tempdir");
    let kubeconfig = write_kubeconfig(workdir.path(), &env_test);
    let health_port = free_port().expect("a free port");
    // `PERF_CONTROLLER_LOG` keeps the controller's log past the run (CI uploads it).
    let log = std::env::var_os("PERF_CONTROLLER_LOG").map_or_else(
        || workdir.path().join("controller.log"),
        std::path::PathBuf::from,
    );
    let spawned = Instant::now();
    let mut controller = Controller {
        child: Command::new(env!("CARGO_BIN_EXE_weebo-si-operator"))
            .args([
                "controller",
                "--health-addr",
                &format!("127.0.0.1:{health_port}"),
            ])
            .env("KUBECONFIG", &kubeconfig)
            .env("POD_NAMESPACE", OPERATOR_NAMESPACE)
            .env(
                "RUST_LOG",
                std::env::var("PERF_RUST_LOG").unwrap_or_else(|_| "info".to_string()),
            )
            // Telemetry writes to stdout: both streams go to the log a failure prints.
            .stdout(std::fs::File::create(&log).expect("controller log"))
            .stderr(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&log)
                    .expect("controller log"),
            )
            .spawn()
            .expect("the controller binary should start"),
        log,
    };
    let pid = controller.pid();

    // 1. Start.
    let ready = loop {
        if http_get(health_port, "/readyz").is_some_and(|(status, _)| status == 200) {
            break spawned.elapsed();
        }
        if let Some(status) = controller.exited() {
            panic!(
                "the controller exited before it was ready ({status}):\n{}",
                controller.log_tail()
            );
        }
        assert!(
            spawned.elapsed() < Duration::from_secs(60),
            "the controller never became ready:\n{}",
            controller.log_tail()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // 2. Convergence: every namespace created, then its baseline awaited.
    let namespaces: Api<Namespace> = Api::all(client.clone());
    let cpu_before = cpu_seconds(pid);
    let fleet_started = Instant::now();
    let created = Arc::new(tokio::sync::Mutex::new(HashMap::<String, Instant>::new()));
    let gate = Arc::new(tokio::sync::Semaphore::new(16));
    let mut creations = tokio::task::JoinSet::new();
    for index in 0..fleet {
        let (namespaces, created, gate) =
            (namespaces.clone(), Arc::clone(&created), Arc::clone(&gate));
        creations.spawn(async move {
            let _permit = gate.acquire().await.expect("semaphore");
            let name = format!("perf-user-{index:04}-che");
            let namespace: Namespace = serde_json::from_value(serde_json::json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": name,
                    "labels": {
                        "app.kubernetes.io/part-of": "che.eclipse.org",
                        "app.kubernetes.io/component": "workspaces-namespace",
                        "hardening.weebo.io/workspace-namespace": "",
                    },
                    "annotations": { "che.eclipse.org/username": format!("perf-user-{index:04}") },
                },
            }))
            .expect("namespace");
            let at = Instant::now();
            namespaces
                .create(&PostParams::default(), &namespace)
                .await
                .expect("namespace create");
            created.lock().await.insert(name, at);
        });
    }

    // Polled while the fleet is still being created, not after: on a slow runner creating 500
    // namespaces takes seconds, and a poll that started only at the end would charge that time
    // to the controller.
    let policies: Api<NetworkPolicy> = Api::all(client.clone());
    let mut latencies: HashMap<String, Duration> = HashMap::new();
    let mut fleet_created = None;
    let deadline = fleet_started + budget_fleet.max(Duration::from_secs(30)) * 3;
    while latencies.len() < fleet {
        while let Some(result) = creations.try_join_next() {
            result.expect("namespace task");
        }
        if fleet_created.is_none() && creations.is_empty() {
            fleet_created = Some(fleet_started.elapsed());
        }
        let seen = Instant::now();
        let list = policies
            .list(&ListParams::default().labels(MANAGED_BY))
            .await
            .expect("list NetworkPolicies");
        let created = created.lock().await;
        for policy in list.items {
            let namespace = policy.namespace().unwrap_or_default();
            if policy.name_any() == "weebo-base"
                && let Some(at) = created.get(&namespace)
            {
                latencies
                    .entry(namespace)
                    .or_insert_with(|| seen.saturating_duration_since(*at));
            }
        }
        drop(created);
        assert!(
            Instant::now() < deadline,
            "only {} of {fleet} namespaces got their baseline:\n{}",
            latencies.len(),
            controller.log_tail()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let fleet_time = fleet_started.elapsed();
    let converge_cpu = cpu_seconds(pid) - cpu_before;
    let slowest = latencies
        .iter()
        .max_by_key(|(_, latency)| **latency)
        .map(|(namespace, _)| namespace.clone())
        .unwrap_or_default();
    let mut sorted: Vec<Duration> = latencies.into_values().collect();
    sorted.sort();
    let (p50, p99, max) = (
        percentile(&sorted, 50.0),
        percentile(&sorted, 99.0),
        *sorted.last().unwrap(),
    );

    // 3. Idle: let the last events settle, then measure a window where nothing changes.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let idle_before = cpu_seconds(pid);
    tokio::time::sleep(idle).await;
    let idle_millicores = (cpu_seconds(pid) - idle_before) / idle.as_secs_f64() * 1000.0;

    // 4. Memory.
    let peak_mib = proc_status_kib(pid, "VmHWM") as f64 / 1024.0;
    let rss_mib = proc_status_kib(pid, "VmRSS") as f64 / 1024.0;

    // Still alive and serving: a process that died mid-run would measure as wonderfully idle.
    assert!(
        http_get(health_port, "/livez").is_some_and(|(status, _)| status == 200),
        "the controller stopped answering /livez:\n{}",
        controller.log_tail()
    );
    let metrics = http_get(health_port, "/metrics")
        .map(|(_, body)| body)
        .unwrap_or_default();
    assert!(
        metrics.contains("weebo_si_config_observed_generation"),
        "/metrics does not expose the operator's own gauges"
    );

    let secs = |d: Duration| format!("{:.2} s", d.as_secs_f64());
    let rows = [
        Row {
            what: "start → /readyz",
            measured: secs(ready),
            budget: secs(budget_start),
            within: ready <= budget_start,
        },
        Row {
            what: "fleet created (apiserver)",
            measured: secs(fleet_created.unwrap_or(fleet_time)),
            budget: "—".into(),
            within: true,
        },
        Row {
            what: "baseline latency p50",
            measured: secs(p50),
            budget: "—".into(),
            within: true,
        },
        Row {
            what: "baseline latency p99",
            measured: secs(p99),
            budget: secs(budget_p99),
            within: p99 <= budget_p99,
        },
        Row {
            what: "baseline latency max",
            measured: format!("{} ({slowest})", secs(max)),
            budget: "—".into(),
            within: true,
        },
        Row {
            what: "whole fleet converged",
            measured: secs(fleet_time),
            budget: secs(budget_fleet),
            within: fleet_time <= budget_fleet,
        },
        Row {
            what: "CPU spent converging",
            measured: format!("{converge_cpu:.2} s"),
            budget: "—".into(),
            within: true,
        },
        Row {
            what: "CPU idle",
            measured: format!("{idle_millicores:.1} m"),
            budget: format!("{budget_idle_millicores:.0} m"),
            within: idle_millicores <= budget_idle_millicores,
        },
        Row {
            what: "memory peak (VmHWM)",
            measured: format!("{peak_mib:.1} MiB"),
            budget: format!("{budget_peak_mib:.0} MiB"),
            within: peak_mib <= budget_peak_mib,
        },
        Row {
            what: "memory resident after idle",
            measured: format!("{rss_mib:.1} MiB"),
            budget: format!("{budget_rss_mib:.0} MiB"),
            within: rss_mib <= budget_rss_mib,
        },
    ];

    report(
        &format!(
            "Operator resource budget — controller, {fleet} workspace namespaces, {}s idle",
            idle.as_secs()
        ),
        &rows,
    );
}

/// Print `rows` as a Markdown table (stdout, and the job summary when set), then fail on any row
/// over its budget.
fn report(title: &str, rows: &[Row]) {
    let mut report =
        format!("### {title}\n\n| measure | measured | budget | |\n| --- | --- | --- | --- |\n");
    for row in rows {
        let verdict = if row.within { "✅" } else { "❌" };
        writeln!(
            report,
            "| {} | {} | {} | {verdict} |",
            row.what, row.measured, row.budget
        )
        .unwrap();
    }
    println!("{report}");
    if let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY") {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(summary)
            .expect("open the job summary");
        writeln!(file, "{report}").expect("write the job summary");
    }

    let over: Vec<&str> = rows
        .iter()
        .filter(|row| !row.within)
        .map(|row| row.what)
        .collect();
    assert!(over.is_empty(), "over budget: {}", over.join(", "));
}

/// Discards every observation: the measurement is the decision, not a counter.
struct SilentObserver;

impl weebo_si_chassis::port::observer::Observer for SilentObserver {
    fn decided(
        &self,
        _feature: weebo_si_chassis::FeatureId,
        _mode: FeatureMode,
        _outcome: &weebo_si_chassis::FeatureOutcome,
    ) {
    }
}

impl ImagePolicyObserver for SilentObserver {
    fn image_judged(
        &self,
        _resource: Resource,
        _team: Option<&weebo_si_crd::TeamName>,
        _verdict: &weebo_si_image_policy::ImageVerdict,
        _platform_only: bool,
    ) {
    }
    fn not_granted(
        &self,
        _resource: Resource,
        _team: Option<&weebo_si_crd::TeamName>,
        _count: usize,
    ) {
    }
    fn variable_resolved(&self, _variable: &VariableName, _result: VariableResult) {}
    fn variable_value_seen(&self, _ns: &NamespaceName, _v: &VariableName, _value: &str) {}
}

#[test]
fn a_pod_with_ten_images_under_sixty_four_rules_is_admitted_within_its_budget() {
    // Skipped rather than failed on a debug build: it needs no apiserver, so unlike the case above
    // nothing else keeps it out of `cargo test --all-features`, and a debug build's microseconds
    // describe nothing we ship. `task envtest:operator-perf` runs it on the release build.
    if cfg!(debug_assertions) {
        eprintln!("skipped: the budget describes the release build (task envtest:operator-perf)");
        return;
    }
    let admissions: usize = env_or("PERF_IMAGE_ADMISSIONS", 5000);
    let budget_p99 = Duration::from_secs_f64(env_or("PERF_BUDGET_IMAGE_P99_MS", 5.0) / 1000.0);

    // 63 rules that never match, then the one that does: the worst case of the linear scan.
    let mut rules: Vec<serde_json::Value> = (0..63)
        .map(|i| serde_json::json!({"from": format!("r{i}.example.io"), "to": format!("registry.pkg.weebo.poc/r{i}")}))
        .collect();
    rules.push(serde_json::json!({"from": "quay.io", "to": "registry.pkg.weebo.poc/quay"}));
    let rewrite: ImageRewriteConfig =
        serde_json::from_value(serde_json::json!({"mode": "Enforce", "rules": rules})).unwrap();
    let policy: ImagePolicyConfig = serde_json::from_value(serde_json::json!({
        "mode": "Enforce",
        "catalog": [{"key": "mirror", "patterns": ["registry.pkg.weebo.poc/quay/devfile/**"]}],
        "default": ["mirror"],
    }))
    .unwrap();
    let (policy, _) = policy.resolve(&[]);
    let loaded = LoadedRewrite::load(Some(&policy), Some(&rewrite));
    assert!(loaded.rules.is_ok(), "{:?}", loaded.rules);
    let (_, pod_registry, rewrite_registry) = registries(
        Arc::new(RwLock::new(Some(policy))),
        Arc::new(RwLock::new(Some(loaded))),
        Arc::new(SilentObserver),
    );

    let namespace = NamespaceName::new("dev-ws-perf");
    let pod = |host: &str| -> DynamicObject {
        let containers: Vec<serde_json::Value> = (0..10)
            .map(|i| serde_json::json!({"name": format!("c{i}"), "image": format!("{host}/devfile/tool-{i}:v1")}))
            .collect();
        serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "workspace-perf", "namespace": namespace.as_str()},
            "spec": {"containers": containers},
        }))
        .unwrap()
    };
    let upstream = pod("quay.io");
    let body = serde_json::to_value(&upstream).unwrap();
    // What the apiserver sends the validating webhook once the patch is applied.
    let mirrored = pod("registry.pkg.weebo.poc/quay");

    let gate = FakeFeatureGate::new(FeatureMode::Enforce, Vec::new());
    let namespaces = FakeNamespaceView::new([(
        namespace.clone(),
        NamespaceFacts {
            labels: BTreeMap::new(),
            selection_annotation: None,
        },
    )]);
    let catalog = FakeDwocCatalog::new(std::iter::empty());
    let observer = SilentObserver;

    let (mut mutate, mut validate, mut both) = (
        Vec::with_capacity(admissions),
        Vec::with_capacity(admissions),
        Vec::with_capacity(admissions),
    );
    for _ in 0..admissions {
        let started = Instant::now();
        let subject = rewrite_images_from_object(&namespace, Resource::Pod, &upstream, None, false);
        let Ok(AdmitOutcome::Allow { mutations, .. }) = admit(
            &rewrite_registry,
            &subject,
            &gate,
            &namespaces,
            &catalog,
            &observer,
        ) else {
            panic!("the rewrite must allow");
        };
        let patch = render_patch(&body, &mutations);
        let mutated = started.elapsed();
        assert_eq!(mutations.len(), 11, "10 images and the annotation");
        std::hint::black_box(patch);

        let started = Instant::now();
        let subject = pod_images_from_object(&namespace, &mirrored, VariableValues::new());
        let outcome = admit(
            &pod_registry,
            &subject,
            &gate,
            &namespaces,
            &catalog,
            &observer,
        );
        let validated = started.elapsed();
        assert!(
            matches!(outcome, Ok(AdmitOutcome::Allow { .. })),
            "the rewritten pod must be admitted: {outcome:?}"
        );

        mutate.push(mutated);
        validate.push(validated);
        both.push(mutated + validated);
    }
    for samples in [&mut mutate, &mut validate, &mut both] {
        samples.sort();
    }

    let micros = |d: Duration| format!("{:.0} µs", d.as_secs_f64() * 1e6);
    let p99 = percentile(&both, 99.0);
    report(
        &format!("Image admission — one pod, 10 images, 64 imageRewrite rules, {admissions} runs"),
        &[
            Row {
                what: "/mutate/v1/pods p50",
                measured: micros(percentile(&mutate, 50.0)),
                budget: "—".into(),
                within: true,
            },
            Row {
                what: "/mutate/v1/pods p99",
                measured: micros(percentile(&mutate, 99.0)),
                budget: "—".into(),
                within: true,
            },
            Row {
                what: "/validate/v1/pods p99",
                measured: micros(percentile(&validate, 99.0)),
                budget: "—".into(),
                within: true,
            },
            Row {
                what: "mutate + validate p99",
                measured: micros(p99),
                budget: micros(budget_p99),
                within: p99 <= budget_p99,
            },
        ],
    );
}

#[test]
fn devfile_contract_adds_under_a_millisecond_to_a_devworkspace_admission() {
    // Same reason as the image case: a debug build's microseconds describe nothing we ship.
    if cfg!(debug_assertions) {
        eprintln!("skipped: the budget describes the release build (task envtest:operator-perf)");
        return;
    }
    let admissions: usize = env_or("PERF_DEVFILE_ADMISSIONS", 5000);
    let budget_p99 = Duration::from_secs_f64(env_or("PERF_BUDGET_DEVFILE_P99_MS", 1.0) / 1000.0);

    // 64 denied prefixes that never match: the worst case of the linear scan.
    let denied: Vec<serde_json::Value> = (0..64)
        .map(|i| serde_json::json!({"uriPrefix": format!("https://example.com/denied-{i}/")}))
        .collect();
    let config: weebo_si_crd::DevfileContractConfig = serde_json::from_value(serde_json::json!({
        "mode": "Enforce", "currentContract": 3, "minimumContract": 2,
        "minimumSchemaVersion": "2.2.0", "deniedParents": denied,
    }))
    .unwrap();
    let registry = weebo_si_webhook::devfile_contract_registry(Arc::new(RwLock::new(Some(config))));

    let namespace = NamespaceName::new("dev-ws-perf");
    // Outdated on every check, so every warning is rendered; the annotation pads to 4 KiB.
    let workspace: DynamicObject = serde_json::from_value(serde_json::json!({
        "apiVersion": "workspace.devfile.io/v1alpha2",
        "kind": "DevWorkspace",
        "metadata": {
            "name": "weebo-che-project",
            "namespace": namespace.as_str(),
            "annotations": {"che.eclipse.org/devfile": format!("{}schemaVersion: 2.1.0\n", "# x\n".repeat(1000))},
        },
        "spec": {"started": true, "template": {
            "attributes": {"weebo.io/platform-contract": 1, "weebo.io/generator": "weebo-devfile-gen 1.4.0"},
            "parent": {"uri": "https://raw.githubusercontent.com/batleforc/WeeboDevImage/refs/heads/main/che-min-mise/devfile.yaml"},
        }},
    }))
    .unwrap();
    let body = serde_json::to_value(&workspace).unwrap();

    let gate = FakeFeatureGate::new(FeatureMode::Enforce, Vec::new());
    let namespaces = FakeNamespaceView::new([(
        namespace.clone(),
        NamespaceFacts {
            labels: BTreeMap::new(),
            selection_annotation: None,
        },
    )]);
    let catalog = FakeDwocCatalog::new(std::iter::empty());
    let observer = SilentObserver;

    let mut samples = Vec::with_capacity(admissions);
    for _ in 0..admissions {
        let started = Instant::now();
        let subject = weebo_si_webhook::extract::devfile_workspace_from_object(
            &namespace,
            &workspace,
            None,
            &kube::core::admission::Operation::Create,
        );
        let Ok(AdmitOutcome::Allow {
            mutations,
            warnings,
        }) = admit(&registry, &subject, &gate, &namespaces, &catalog, &observer)
        else {
            panic!("an outdated devfile must be admitted");
        };
        let patch = render_patch(&body, &mutations);
        samples.push(started.elapsed());
        assert_eq!((mutations.len(), warnings.len()), (2, 3), "{warnings:?}");
        std::hint::black_box(patch);
    }
    samples.sort();

    let micros = |d: Duration| format!("{:.0} µs", d.as_secs_f64() * 1e6);
    let p99 = percentile(&samples, 99.0);
    report(
        &format!(
            "devfile-contract on /mutate/v1alpha1/devworkspaces — 64 deniedParents, 4 KiB annotation, {admissions} runs"
        ),
        &[
            Row {
                what: "devfile-contract p50",
                measured: micros(percentile(&samples, 50.0)),
                budget: "—".into(),
                within: true,
            },
            Row {
                what: "devfile-contract p99 (added to the route)",
                measured: micros(p99),
                budget: micros(budget_p99),
                within: p99 <= budget_p99,
            },
        ],
    );
}

impl weebo_si_pod_identity::PodIdentityObserver for SilentObserver {
    fn rewrites(
        &self,
        _pod: &weebo_si_pod_identity::PodSubject,
        _r: &[weebo_si_pod_identity::Rewrite],
    ) {
    }
    fn violations(
        &self,
        _pod: &weebo_si_pod_identity::PodSubject,
        _v: &[weebo_si_pod_identity::Judged],
    ) {
    }
}

#[test]
fn pod_identity_admission_cost_is_measured() {
    if cfg!(debug_assertions) {
        eprintln!("skipped: the rows describe the release build (task envtest:operator-perf)");
        return;
    }
    let admissions: usize = env_or("PERF_IDENTITY_ADMISSIONS", 5000);
    let config: weebo_si_crd::PodIdentityConfig =
        serde_json::from_value(serde_json::json!({"mode": "Enforce"})).unwrap();
    let (mutation, validation) = weebo_si_pod_identity_adapters::registries(
        Arc::new(RwLock::new(Some(config))),
        Arc::new(SilentObserver),
    );

    let namespace = NamespaceName::new("dev-ws-perf");
    // `container` is each container's securityContext, `None` for none at all.
    let request = |security_context: serde_json::Value,
                   host_users: Option<bool>,
                   container: Option<serde_json::Value>| {
        let with = |name: String| {
            let mut c = serde_json::json!({"name": name, "image": "x"});
            if let Some(sc) = &container {
                c["securityContext"] = sc.clone();
            }
            c
        };
        let containers: Vec<serde_json::Value> = (0..4).map(|i| with(format!("c{i}"))).collect();
        let init = with("project-clone".into());
        let review: kube::core::admission::AdmissionReview<DynamicObject> =
            serde_json::from_value(serde_json::json!({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "request": {
                    "uid": "perf",
                    "kind": {"group": "", "version": "v1", "kind": "Pod"},
                    "resource": {"group": "", "version": "v1", "resource": "pods"},
                    "operation": "CREATE",
                    "userInfo": {},
                    "namespace": namespace.as_str(),
                    "object": {
                        "apiVersion": "v1", "kind": "Pod",
                        "metadata": {"generateName": "workspace-perf-", "namespace": namespace.as_str()},
                        "spec": {
                            "hostUsers": host_users,
                            "securityContext": security_context,
                            "initContainers": [init],
                            "containers": containers,
                        },
                    },
                    "dryRun": false,
                },
            }))
            .unwrap();
        let request: kube::core::admission::AdmissionRequest<DynamicObject> =
            review.try_into().unwrap();
        request
    };
    // DWO v1.1.1's pod, then the same pod as the apiserver sends it to validation once patched.
    let raw = request(
        serde_json::json!({"runAsUser": 1234, "runAsGroup": 0, "fsGroup": 1234}),
        None,
        None,
    );
    let body = serde_json::to_value(raw.object.as_ref().unwrap()).unwrap();
    let patched = request(
        serde_json::json!({
            "runAsUser": 1234, "runAsGroup": 1234, "fsGroup": 1234,
            "fsGroupChangePolicy": "OnRootMismatch", "supplementalGroupsPolicy": "Strict",
            "runAsNonRoot": true,
        }),
        Some(false),
        Some(serde_json::json!({
            "allowPrivilegeEscalation": false,
            "capabilities": {"drop": ["ALL"]},
        })),
    );

    let gate = FakeFeatureGate::new(FeatureMode::Enforce, Vec::new());
    let namespaces = FakeNamespaceView::new([(
        namespace.clone(),
        NamespaceFacts {
            labels: BTreeMap::new(),
            selection_annotation: None,
        },
    )]);
    let catalog = FakeDwocCatalog::new(std::iter::empty());
    let observer = SilentObserver;

    let (mut mutate, mut validate) = (
        Vec::with_capacity(admissions),
        Vec::with_capacity(admissions),
    );
    for _ in 0..admissions {
        let started = Instant::now();
        let subject = weebo_si_pod_identity_adapters::pod_subject_from_request(&raw).unwrap();
        let Ok(AdmitOutcome::Allow { mutations, .. }) =
            admit(&mutation, &subject, &gate, &namespaces, &catalog, &observer)
        else {
            panic!("the mutation must allow");
        };
        let patch = render_patch(&body, &mutations);
        mutate.push(started.elapsed());
        // 5 on the pod, then 2 on each of its 5 containers (PSA restricted's container half).
        assert_eq!(mutations.len(), 15, "{mutations:?}");
        std::hint::black_box(patch);

        let started = Instant::now();
        let subject = weebo_si_pod_identity_adapters::pod_subject_from_request(&patched).unwrap();
        let outcome = admit(
            &validation,
            &subject,
            &gate,
            &namespaces,
            &catalog,
            &observer,
        );
        validate.push(started.elapsed());
        assert!(
            matches!(outcome, Ok(AdmitOutcome::Allow { .. })),
            "the patched pod must be admitted: {outcome:?}"
        );
    }
    mutate.sort();
    validate.sort();

    let micros = |d: Duration| format!("{:.0} µs", d.as_secs_f64() * 1e6);
    let row = |what: &'static str, measured: Duration| Row {
        what,
        measured: micros(measured),
        budget: "—".into(),
        within: true,
    };
    report(
        &format!("pod-identity — one DWO pod, 5 containers, {admissions} runs"),
        &[
            row("/mutate/v1/pods/identity p50", percentile(&mutate, 50.0)),
            row("/mutate/v1/pods/identity p99", percentile(&mutate, 99.0)),
            row(
                "/validate/v1/pods/identity p50",
                percentile(&validate, 50.0),
            ),
            row(
                "/validate/v1/pods/identity p99",
                percentile(&validate, 99.0),
            ),
        ],
    );
}
