//! 解析「部署用户的 Docker 运行环境」，让以 root 常驻的 gwlinkd 派生的
//! `gops` / `docker compose` 子进程与手工部署时看到的实现一致。
//!
//! 为什么不能只写死几个插件路径：不同 Docker 实现（Docker Desktop / OrbStack / Colima /
//! Rancher Desktop / Homebrew docker CLI / Linux docker CE / rootless docker / Podman shim）
//! 的 CLI 位置、插件目录、context 与 socket 都不同。这里不识别实现名，而是：
//!   1. 从栈 / 工程目录属主推导**部署用户**（以 root 运行时，服务进程的 `HOME=/var/root`
//!      会丢掉用户的 `~/.docker/config.json` 与 `~/.docker/cli-plugins`）；
//!   2. 构造该用户的 `PATH` / `DOCKER_CONFIG` / `XDG_RUNTIME_DIR` 环境，注入 Docker 相关子进程；
//!   3. 用**能力探测**（`docker compose version`）挑可用的 docker CLI；context 由 Docker CLI
//!      按 `DOCKER_CONFIG` 自己解析；
//!   4. 仍不可用时，才从 CLI 自身 / 用户配置 / 常见安装位置推导 compose 插件并补到系统级
//!      插件目录（[`SYSTEM_PLUGIN_DIR`]），再验证；实现专属路径只是 hint。
//!
//! **不降权**：gwlinkd 仍以 root 运行，只给子进程叠加环境变量（`PATH` / `HOME` /
//! `DOCKER_CONFIG` 等）；不修改子进程 uid/gid，避免破坏依赖 root 的配置 / 生效命令。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::CStr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::config::Config;

/// 系统级 CLI 插件目录（docker CLI 在所有 HOME 下都会扫它）。
pub const SYSTEM_PLUGIN_DIR: &str = "/usr/local/lib/docker/cli-plugins";

/// 解析结果：子进程环境覆盖 + 诊断信息。
#[derive(Debug, Clone, Default)]
pub struct DockerRuntime {
    /// 给子进程叠加的环境变量（`PATH` / `DOCKER_CONFIG` / `XDG_RUNTIME_DIR` …）。
    pub env: Vec<(String, String)>,
    /// 部署用户（诊断）。
    pub user: Option<String>,
    /// 探测到的 docker CLI 路径（诊断）。
    pub docker: Option<PathBuf>,
    /// `docker context show`（诊断）。
    pub context: Option<String>,
    /// `docker compose version` 输出（`None` = 不可用）。
    pub compose_version: Option<String>,
    /// 自愈 / 探测说明（日志用）。
    pub notes: Vec<String>,
}

impl DockerRuntime {
    pub fn child_env(&self) -> &[(String, String)] {
        &self.env
    }

    pub fn summary(&self) -> String {
        format!(
            "user={} docker={} context={} compose={}",
            self.user.as_deref().unwrap_or("-"),
            self.docker
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.context.as_deref().unwrap_or("-"),
            self.compose_version.as_deref().unwrap_or("-"),
        )
    }

    /// 启动时记录一次解析结果（问题要能直接从日志看出来）。
    pub fn log_startup(&self) {
        if self.compose_version.is_some() {
            log::info!("event=DockerRuntimeResolved {}", self.summary());
        } else {
            log::warn!("event=DockerRuntimeUnavailable {}", self.summary());
        }
        for note in &self.notes {
            log::info!("event=DockerRuntimeNote {}", note);
        }
    }

    /// 每次操作前解析时只记录异常 / 自愈说明，避免每轮刷 INFO。
    pub fn log_notes(&self) {
        for note in &self.notes {
            log::info!("event=DockerRuntimeNote {}", note);
        }
    }
}

/// 解析当前 gwlinkd 进程应使用的 Docker 运行环境。
///
/// 非 root（开发态手动跑）直接沿用当前用户环境：不覆盖任何变量，保持行为不变。
pub fn resolve(config: &Config) -> DockerRuntime {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 {
            return DockerRuntime {
                user: std::env::var("USER").ok(),
                ..Default::default()
            };
        }
        let Some(user) = deployment_user(config) else {
            return DockerRuntime {
                user: None,
                notes: vec![
                    "未能从栈 / 工程目录推导部署用户；沿用 root 的 Docker 环境".to_string(),
                ],
                ..Default::default()
            };
        };
        resolve_for_user(&user, Path::new(SYSTEM_PLUGIN_DIR))
    }
    #[cfg(not(unix))]
    {
        let _ = config;
        DockerRuntime::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuntimeUser {
    uid: u32,
    name: String,
    home: PathBuf,
}

#[cfg(unix)]
fn passwd_to_user(passwd: &libc::passwd) -> Option<RuntimeUser> {
    let name = unsafe { CStr::from_ptr(passwd.pw_name) }
        .to_str()
        .ok()?
        .to_string();
    let home = unsafe { CStr::from_ptr(passwd.pw_dir) }.to_str().ok()?;
    if home.is_empty() {
        return None;
    }
    Some(RuntimeUser {
        uid: passwd.pw_uid,
        name,
        home: PathBuf::from(home),
    })
}

#[cfg(unix)]
fn user_by_uid(uid: u32) -> Option<RuntimeUser> {
    let mut buf = vec![0_u8; 16 * 1024];
    loop {
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut passwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            let next = buf.len() * 2;
            buf.resize(next, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return passwd_to_user(&passwd);
    }
}

#[cfg(unix)]
fn user_by_name(name: &str) -> Option<RuntimeUser> {
    let name_c = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0_u8; 16 * 1024];
    loop {
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                name_c.as_ptr(),
                &mut passwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            let next = buf.len() * 2;
            buf.resize(next, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return passwd_to_user(&passwd);
    }
}

/// 从配置指向的目录 / 文件属主推导部署用户。
#[cfg(unix)]
fn deployment_user(config: &Config) -> Option<RuntimeUser> {
    use std::os::unix::fs::MetadataExt;

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = config.upgrade_project_dir.as_ref() {
        candidates.push(dir.clone());
    }
    if let Ok(dir) = crate::sys_root::control_workdir(config) {
        candidates.push(dir);
    }
    if let Some(dir) = config.wparse_work_dir.as_ref() {
        candidates.push(dir.clone());
    }
    if let Ok(dir) = crate::wparse_env::resolve_work_dir(config) {
        candidates.push(dir);
    }
    if let Some(dir) = config.agent_package_drop_dir.as_ref() {
        candidates.push(dir.clone());
    }
    if let Some(path) = config.pub_config_path.as_ref() {
        candidates.push(path.clone());
    }
    for path in candidates {
        if let Ok(meta) = std::fs::metadata(&path) {
            let uid = meta.uid();
            if uid != 0
                && let Some(user) = user_by_uid(uid)
                && user.home.is_dir()
            {
                return Some(user);
            }
        }
    }
    // 从 sudo 调起（安装 / 手动调试）时仍能知道部署用户。
    if let Some(uid) = std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        && uid != 0
        && let Some(user) = user_by_uid(uid)
        && user.home.is_dir()
    {
        return Some(user);
    }
    if let Some(name) = std::env::var("SUDO_USER")
        .ok()
        .filter(|name| !name.is_empty() && name != "root")
        && let Some(user) = user_by_name(&name)
        && user.uid != 0
        && user.home.is_dir()
    {
        return Some(user);
    }
    // 最后的兜底：栈目录属主是 root 等无法推导时，单用户机器上从常见 home 根找
    // **带 docker compose 插件**的用户；多个候选就放弃（不猜，避免选错人的 daemon）。
    let mut found: Vec<RuntimeUser> = Vec::new();
    for base in ["/Users", "/home"] {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let home = entry.path();
            if !home.is_dir() {
                continue;
            }
            if !is_executable(&home.join(".docker/cli-plugins/docker-compose")) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&home) else {
                continue;
            };
            let uid = meta.uid();
            if uid == 0 {
                continue;
            }
            if let Some(user) = user_by_uid(uid)
                && !found.iter().any(|existing| existing.uid == user.uid)
            {
                found.push(user);
            }
        }
    }
    if found.len() == 1 {
        return found.pop();
    }
    None
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !value.is_empty() && !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

/// 构造部署用户视角的 PATH：用户级入口（Rancher / Docker / 本地安装）在前，系统目录与
/// 原 PATH 在后。这样 `docker` / `docker-compose` / Podman shim 都按用户的直觉解析。
fn build_user_path(current_path: &str, home: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for sub in [".rd/bin", ".docker/bin", ".local/bin", "bin"] {
        push_unique(&mut parts, home.join(sub).display().to_string());
    }
    for dir in [
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        push_unique(&mut parts, dir.to_string());
    }
    for dir in current_path.split(':') {
        push_unique(&mut parts, dir.to_string());
    }
    parts.join(":")
}

fn docker_candidates(path: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join("docker");
        if is_executable(&candidate) && !found.iter().any(|existing| existing == &candidate) {
            found.push(candidate);
        }
    }
    found
}

fn apply_env(cmd: &mut Command, env: &[(String, String)]) {
    for (key, value) in env {
        cmd.env(key, value);
    }
}

/// 探测命令的超时：`docker compose version` / `docker context show` 正常是几十毫秒，
/// 但坏插件 / 错架构的二进制可能挂住 —— 不能让 gwlinkd 启动或绑定补偿被它拖死。
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

struct ProbeOutput {
    success: bool,
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

fn run_probe(cmd: Command) -> Result<ProbeOutput, String> {
    run_probe_with_timeout(cmd, PROBE_TIMEOUT)
}

fn run_probe_with_timeout(mut cmd: Command, timeout: Duration) -> Result<ProbeOutput, String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("无法启动：{err}"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_string(&mut stdout);
                }
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Ok(ProbeOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                    code: status.code(),
                });
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("超时（{}s）", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(format!("等待子进程失败：{err}")),
        }
    }
}

fn probe_compose(docker: &Path, env: &[(String, String)]) -> Result<String, String> {
    let mut cmd = Command::new(docker);
    cmd.args(["compose", "version"]);
    apply_env(&mut cmd, env);
    let output = run_probe(cmd).map_err(|err| format!("{}：{err}", docker.display()))?;
    if output.success {
        let line = output
            .stdout
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        Ok(if line.is_empty() {
            "docker compose version ok".to_string()
        } else {
            line
        })
    } else {
        let detail = output
            .stderr
            .lines()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            .map(str::to_string)
            .unwrap_or_else(|| format!("exit={:?}", output.code));
        Err(detail)
    }
}

fn probe_context(docker: &Path, env: &[(String, String)]) -> Option<String> {
    let mut cmd = Command::new(docker);
    cmd.args(["context", "show"]);
    apply_env(&mut cmd, env);
    let output = run_probe(cmd).ok()?;
    if !output.success {
        return None;
    }
    let text = output.stdout.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// 把选中的 docker 所在目录提到 PATH 最前：探测可能选中后面的候选，但 gops 调的是
/// PATH 上的第一个 `docker`，不提前就会继续调用前面失败的那个。
fn prepend_path_dir(path: &str, dir: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    push_unique(&mut parts, dir.to_string());
    for part in path.split(':') {
        push_unique(&mut parts, part.to_string());
    }
    parts.join(":")
}

fn env_value<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn docker_config_has_current_context(config_dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(config_dir.join("config.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value
        .get("currentContext")
        .and_then(|ctx| ctx.as_str())
        .is_some_and(|ctx| !ctx.is_empty())
}

/// rootless docker 的 socket 在 `$XDG_RUNTIME_DIR/docker.sock`，客户端需 `DOCKER_HOST` 指向它。
/// 仅当用户没有显式 context、且系统默认 socket 也不存在时采用（避免盖掉 Colima 等 context）。
fn rootless_docker_host(xdg: &Path, config_dir: &Path, root_socket: &Path) -> Option<String> {
    let socket = xdg.join("docker.sock");
    if !socket.exists() || root_socket.exists() || docker_config_has_current_context(config_dir) {
        return None;
    }
    Some(format!("unix://{}", socket.display()))
}

fn push_unique_path(values: &mut Vec<PathBuf>, value: PathBuf) {
    if !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

/// 系统级插件目录里补一个可用的 `docker-compose` 软链（只在探测失败时调）。
///
/// 候选按「最贴近当前 docker CLI」优先：CLI 真实目录 → CLI 父目录 → 已知安装位置 →
/// 用户 `DOCKER_CONFIG` / `~/.docker/cli-plugins` → PATH 上的 `docker-compose`。
/// 每链一个就真跑一次 `docker compose version`，不通立即撤销换下一个。
#[cfg(unix)]
fn repair_compose_plugin(
    dockers: &[PathBuf],
    env: &[(String, String)],
    plugin_dir: &Path,
    user: &RuntimeUser,
) -> (bool, Vec<String>) {
    let mut notes = Vec::new();
    let dest = plugin_dir.join("docker-compose");
    if let Ok(meta) = std::fs::symlink_metadata(&dest)
        && !meta.file_type().is_symlink()
    {
        notes.push(format!("{} 已存在且不是软链，不覆盖", dest.display()));
        return (false, notes);
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for docker in dockers {
        if let Ok(real) = std::fs::canonicalize(docker)
            && let Some(dir) = real.parent()
        {
            push_unique_path(
                &mut candidates,
                dir.join("cli-plugins").join("docker-compose"),
            );
            push_unique_path(&mut candidates, dir.join("docker-compose"));
            if let Some(parent) = dir.parent() {
                push_unique_path(
                    &mut candidates,
                    parent.join("cli-plugins").join("docker-compose"),
                );
                push_unique_path(&mut candidates, parent.join("bin").join("docker-compose"));
            }
        }
        if let Some(dir) = docker.parent() {
            push_unique_path(&mut candidates, dir.join("docker-compose"));
            push_unique_path(
                &mut candidates,
                dir.join("cli-plugins").join("docker-compose"),
            );
        }
    }
    // 常见安装位置：只是 hint，不起判定作用。
    for path in [
        "/Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose",
        "/Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose",
        "/opt/homebrew/bin/docker-compose",
        "/usr/local/bin/docker-compose",
        "/opt/homebrew/lib/docker/cli-plugins/docker-compose",
        "/usr/local/libexec/docker/cli-plugins/docker-compose",
        "/usr/libexec/docker/cli-plugins/docker-compose",
        "/usr/lib/docker/cli-plugins/docker-compose",
        "/usr/bin/docker-compose",
    ] {
        push_unique_path(&mut candidates, PathBuf::from(path));
    }
    if let Some(config_dir) = env_value(env, "DOCKER_CONFIG") {
        push_unique_path(
            &mut candidates,
            Path::new(config_dir)
                .join("cli-plugins")
                .join("docker-compose"),
        );
    }
    push_unique_path(
        &mut candidates,
        user.home
            .join(".docker")
            .join("cli-plugins")
            .join("docker-compose"),
    );
    if let Some(path) = env_value(env, "PATH") {
        for dir in path.split(':') {
            if !dir.is_empty() {
                push_unique_path(&mut candidates, Path::new(dir).join("docker-compose"));
            }
        }
    }

    let mut link_failed = false;
    for candidate in candidates {
        if candidate == dest || !is_executable(&candidate) {
            continue;
        }
        if let Err(err) = std::fs::create_dir_all(plugin_dir) {
            notes.push(format!("创建 {} 失败：{err}", plugin_dir.display()));
            link_failed = true;
            break;
        }
        if std::fs::symlink_metadata(&dest).is_ok() {
            let _ = std::fs::remove_file(&dest);
        }
        match std::os::unix::fs::symlink(&candidate, &dest) {
            Ok(()) => {
                if dockers
                    .iter()
                    .any(|docker| probe_compose(docker, env).is_ok())
                {
                    notes.push(format!(
                        "已修复：{} -> {}（供 gwlinkd 运行身份使用）",
                        dest.display(),
                        candidate.display()
                    ));
                    return (true, notes);
                }
                // 这个候选不可用（v1 / 架构不符）：撤销，继续试下一个。
                let _ = std::fs::remove_file(&dest);
            }
            Err(err) => {
                notes.push(format!("创建 {} 失败：{err}", dest.display()));
                link_failed = true;
                break;
            }
        }
    }
    if !link_failed {
        notes.push(
            "未找到可用的 docker-compose 插件；请安装 Compose V2，或确认部署用户的 `docker compose version` 可跑"
                .to_string(),
        );
    }
    (false, notes)
}

#[cfg(not(unix))]
fn repair_compose_plugin(
    _dockers: &[PathBuf],
    _env: &[(String, String)],
    _plugin_dir: &Path,
    _user: &RuntimeUser,
) -> (bool, Vec<String>) {
    (false, vec![])
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn resolve_for_user(user: &RuntimeUser, plugin_dir: &Path) -> DockerRuntime {
    let current_path = std::env::var("PATH").unwrap_or_default();
    let path = build_user_path(&current_path, &user.home);
    resolve_with_path(user, plugin_dir, path)
}

fn resolve_with_path(user: &RuntimeUser, plugin_dir: &Path, path: String) -> DockerRuntime {
    let mut runtime = DockerRuntime {
        user: Some(user.name.clone()),
        ..Default::default()
    };
    runtime.env.push(("PATH".to_string(), path.clone()));
    // 子进程以部署用户的 HOME / 用户名为准：Docker / Podman shim 等实现都会读 HOME 找配置、
    // machine socket、CLI 缓存；gops 的项目模板 `${HOME}` 也回到手工部署时的同一位置。
    runtime
        .env
        .push(("HOME".to_string(), user.home.display().to_string()));
    runtime.env.push(("USER".to_string(), user.name.clone()));
    runtime.env.push(("LOGNAME".to_string(), user.name.clone()));
    let docker_config = user.home.join(".docker");
    if docker_config.is_dir() {
        runtime.env.push((
            "DOCKER_CONFIG".to_string(),
            docker_config.display().to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let xdg = PathBuf::from(format!("/run/user/{}", user.uid));
        if xdg.is_dir() {
            runtime
                .env
                .push(("XDG_RUNTIME_DIR".to_string(), xdg.display().to_string()));
            // rootless docker：用户 shell 里靠 DOCKER_HOST 指到 $XDG_RUNTIME_DIR/docker.sock，
            // 服务进程没有这份环境；在用户没有显式 context、且默认 socket 不存在时补上。
            if let Some(host) =
                rootless_docker_host(&xdg, &docker_config, Path::new("/var/run/docker.sock"))
            {
                runtime.env.push(("DOCKER_HOST".to_string(), host));
            }
        }
    }

    let dockers = docker_candidates(&path);
    if dockers.is_empty() {
        runtime
            .notes
            .push("PATH 里找不到 docker 可执行文件".to_string());
        return runtime;
    }
    let mut first_error: Option<String> = None;
    for docker in &dockers {
        match probe_compose(docker, &runtime.env) {
            Ok(version) => {
                runtime.docker = Some(docker.clone());
                runtime.compose_version = Some(version);
                break;
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(format!("{}: {err}", docker.display()));
                }
            }
        }
    }
    if runtime.compose_version.is_none() {
        if let Some(err) = &first_error {
            runtime.notes.push(format!("docker compose 不可用：{err}"));
        }
        let (repaired, notes) = repair_compose_plugin(&dockers, &runtime.env, plugin_dir, user);
        runtime.notes.extend(notes);
        if repaired {
            for docker in &dockers {
                if let Ok(version) = probe_compose(docker, &runtime.env) {
                    runtime.docker = Some(docker.clone());
                    runtime.compose_version = Some(version);
                    break;
                }
            }
        }
    }
    if runtime.docker.is_none() {
        runtime.docker = dockers.first().cloned();
    }
    if let Some(docker) = &runtime.docker
        && let Some(dir) = docker.parent()
    {
        let dir = dir.display().to_string();
        if let Some((_, path)) = runtime.env.iter_mut().find(|(key, _)| key == "PATH") {
            let updated = prepend_path_dir(path, &dir);
            *path = updated;
        }
    }
    if runtime.compose_version.is_some()
        && let Some(docker) = &runtime.docker
    {
        runtime.context = probe_context(docker, &runtime.env);
    }
    runtime
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|time| time.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wist-gwlinkd-docker-runtime-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[cfg(unix)]
    fn write_script(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");
    }

    #[test]
    fn user_path_puts_user_entries_before_system_dirs_and_keeps_existing_tail() {
        let path = build_user_path("/usr/bin:/bin", Path::new("/home/alice"));
        assert!(
            path.starts_with(
                "/home/alice/.rd/bin:/home/alice/.docker/bin:/home/alice/.local/bin:/home/alice/bin:"
            ),
            "{path}"
        );
        assert!(path.ends_with(":/usr/sbin:/usr/bin:/sbin:/bin"), "{path}");
        assert_eq!(path.matches("/usr/bin").count(), 1, "{path}");
        assert_eq!(path.matches("/usr/local/bin").count(), 1, "{path}");
    }

    #[cfg(unix)]
    #[test]
    fn docker_candidates_only_returns_executables() {
        let dir = temp_dir("docker-candidates");
        let good = dir.join("good");
        let bad = dir.join("bad");
        write_script(&good.join("docker"), "exit 0");
        std::fs::create_dir_all(&bad).expect("mkdir");
        std::fs::write(bad.join("docker"), "not executable").expect("write");

        let path = format!("{}:{}", good.display(), bad.display());
        let found = docker_candidates(&path);
        assert_eq!(found, vec![good.join("docker")]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 兼容的核心：用部署用户的 `DOCKER_CONFIG` 让 CLI 找到用户的插件 / context，
    /// 而不是依赖实现专属路径。
    #[cfg(unix)]
    #[test]
    fn resolve_for_user_uses_the_deploy_users_docker_config() {
        let dir = temp_dir("resolve-user-config");
        let home = dir.join("home");
        let docker = home.join(".local/bin/docker");
        write_script(
            &docker,
            "if [ \"$1\" = compose ] && [ \"$2\" = version ]; then\n\
             if [ -x \"$DOCKER_CONFIG/cli-plugins/docker-compose\" ]; then\n\
               echo 'Docker Compose version fake'\n\
               exit 0\n\
             fi\n\
             echo \"unknown shorthand flag: 'f' in -f\" >&2\n\
             exit 125\n\
             fi\n\
             exit 0",
        );
        write_script(&home.join(".docker/cli-plugins/docker-compose"), "exit 0");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };

        let runtime = resolve_with_path(
            &user,
            &dir.join("plugins"),
            home.join(".local/bin").display().to_string(),
        );
        assert!(
            runtime
                .compose_version
                .as_deref()
                .is_some_and(|version| version.contains("fake")),
            "{runtime:?}"
        );
        assert_eq!(runtime.docker.as_deref(), Some(docker.as_path()));
        assert!(
            runtime
                .env
                .iter()
                .any(|(key, value)| { key == "HOME" && value == &home.display().to_string() }),
            "子进程应以部署用户的 HOME 运行：{:?}",
            runtime.env
        );
        assert!(
            runtime.env.iter().any(|(key, value)| {
                key == "DOCKER_CONFIG" && value == &home.join(".docker").display().to_string()
            }),
            "{:?}",
            runtime.env
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 用户配置也看不见插件时：从候选里挑一个可执行的链进系统级插件目录并验证通过。
    #[cfg(unix)]
    #[test]
    fn resolve_for_user_repairs_a_missing_system_plugin() {
        let dir = temp_dir("resolve-repair");
        let home = dir.join("home");
        let plugin_dir = dir.join("system-plugins");
        let docker = home.join(".local/bin/docker");
        let marker = plugin_dir.join("docker-compose");
        write_script(
            &docker,
            &format!(
                "if [ \"$1\" = compose ] && [ \"$2\" = version ]; then\n\
                 if [ -x \"{}\" ]; then\n\
                   echo 'Docker Compose version repaired'\n\
                   exit 0\n\
                 fi\n\
                 echo \"unknown shorthand flag: 'f' in -f\" >&2\n\
                 exit 125\n\
                 fi\n\
                 exit 0",
                marker.display()
            ),
        );
        write_script(&home.join(".docker/cli-plugins/docker-compose"), "exit 0");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };

        let runtime = resolve_with_path(
            &user,
            &plugin_dir,
            home.join(".local/bin").display().to_string(),
        );
        assert!(
            runtime
                .compose_version
                .as_deref()
                .is_some_and(|version| version.contains("repaired")),
            "{runtime:?}"
        );
        assert!(
            runtime.notes.iter().any(|note| note.contains("已修复")),
            "{:?}",
            runtime.notes
        );
        assert!(
            std::fs::symlink_metadata(&marker)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(false),
            "系统级目录应留下有效的软链"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn prepend_path_dir_moves_the_chosen_docker_right_to_the_front() {
        let updated = prepend_path_dir("/a:/b:/c", "/b");
        assert_eq!(updated, "/b:/a:/c");
        // 已在最前时不变，不重复。
        assert_eq!(prepend_path_dir("/b:/a", "/b"), "/b:/a");
    }

    /// 探测选中了 PATH 里靠后的 docker 时，必须把它所在目录提到最前：
    /// gops 调的是 PATH 上的第一个 `docker`，不提前会继续调用前面失败的那个。
    #[cfg(unix)]
    #[test]
    fn resolve_for_user_moves_the_working_docker_to_the_front_of_path() {
        let dir = temp_dir("resolve-reorder");
        let home = dir.join("home");
        // 更靠前的候选：compose 不可用；靠后的候选：可用且能报 context。
        write_script(
            &home.join(".local/bin/docker"),
            "if [ \"$1\" = compose ]; then\n\
             echo \"unknown shorthand flag: 'f' in -f\" >&2\n\
             exit 125\n\
             fi\n\
             exit 0",
        );
        let working = home.join("bin/docker");
        write_script(
            &working,
            "if [ \"$1\" = compose ] && [ \"$2\" = version ]; then\n\
             echo 'Docker Compose version from-bin'\n\
             exit 0\n\
             fi\n\
             if [ \"$1\" = context ] && [ \"$2\" = show ]; then\n\
             echo 'colima'\n\
             exit 0\n\
             fi\n\
             exit 0",
        );
        write_script(&home.join(".docker/cli-plugins/docker-compose"), "exit 0");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };

        let runtime = resolve_with_path(
            &user,
            &dir.join("plugins"),
            format!(
                "{}:{}",
                home.join(".local/bin").display(),
                home.join("bin").display()
            ),
        );
        assert_eq!(runtime.docker.as_deref(), Some(working.as_path()));
        assert!(
            runtime
                .compose_version
                .as_deref()
                .is_some_and(|version| version.contains("from-bin")),
            "{runtime:?}"
        );
        assert_eq!(runtime.context.as_deref(), Some("colima"));
        let path = env_value(&runtime.env, "PATH").unwrap_or("");
        assert!(
            path.starts_with(&format!("{}:", home.join("bin").display())),
            "选中的 docker 目录必须在 PATH 最前：{path}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 候选插件不工作时（如 v1 / 架构不符）要撤销并继续试下一个，最终只保留验证通过的那一个。
    #[cfg(unix)]
    #[test]
    fn repair_skips_a_broken_candidate_and_uses_the_next_working_one() {
        let dir = temp_dir("repair-next-candidate");
        let home = dir.join("home");
        let plugin_dir = dir.join("system-plugins");
        let dest = plugin_dir.join("docker-compose");
        let good = home.join(".docker/cli-plugins/docker-compose");
        write_script(
            &home.join(".local/bin/docker"),
            &format!(
                "if [ \"$1\" = compose ] && [ \"$2\" = version ]; then\n\
             if [ -L \"{}\" ] && [ \"$(readlink \"{}\")\" = \"{}\" ]; then\n\
             echo 'Docker Compose version good'\n\
             exit 0\n\
             fi\n\
             echo \"unknown shorthand flag: 'f' in -f\" >&2\n\
             exit 125\n\
             fi\n\
             exit 0",
                dest.display(),
                dest.display(),
                good.display()
            ),
        );
        // CLI 同目录下的第一个候选：会被 link 但验证不通过，必须撤销。
        write_script(&home.join(".local/bin/docker-compose"), "exit 1");
        // 后面的可用候选。
        write_script(&good, "exit 0");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };
        // 探测环境 PATH 只含测试目录（隔离系统 docker），假 docker 用到的 readlink 单独提供。
        let tools = dir.join("tools");
        std::fs::create_dir_all(&tools).expect("mkdir tools");
        for readlink in ["/usr/bin/readlink", "/bin/readlink"] {
            if Path::new(readlink).exists() {
                std::os::unix::fs::symlink(readlink, tools.join("readlink"))
                    .expect("link readlink");
                break;
            }
        }

        let runtime = resolve_with_path(
            &user,
            &plugin_dir,
            format!("{}:{}", home.join(".local/bin").display(), tools.display()),
        );
        assert!(
            runtime
                .compose_version
                .as_deref()
                .is_some_and(|version| version.contains("good")),
            "{runtime:?}"
        );
        assert_eq!(
            std::fs::read_link(&dest).ok().as_deref(),
            Some(good.as_path())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 系统级目录里已有普通文件（非软链）时不能悄悄覆盖（可能是包管理器装的）。
    #[cfg(unix)]
    #[test]
    fn repair_refuses_to_overwrite_a_regular_plugin_file() {
        let dir = temp_dir("repair-regular");
        let plugin_dir = dir.join("system-plugins");
        std::fs::create_dir_all(&plugin_dir).expect("mkdir");
        let dest = plugin_dir.join("docker-compose");
        std::fs::write(&dest, "keep me").expect("write");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: dir.join("home"),
        };
        let (repaired, notes) = repair_compose_plugin(&[], &[], &plugin_dir, &user);
        assert!(!repaired);
        assert!(
            notes.iter().any(|note| note.contains("不是软链")),
            "{notes:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&dest).expect("still there"),
            "keep me"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 探测必须有超时：坏插件 / 错架构二进制挂住时不能拖死启动或绑定补偿。
    #[cfg(unix)]
    #[test]
    fn probe_times_out_a_hanging_command() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 5"]);
        let started = Instant::now();
        let result = run_probe_with_timeout(cmd, Duration::from_millis(80));
        assert!(result.is_err(), "挂住的探测必须报超时");
        assert!(started.elapsed() < Duration::from_secs(3), "应及时终止");
    }

    /// passwd 查询是部署用户推导的基础（getpwuid_r / getpwnam_r 都要能正确拷出值）。
    #[cfg(unix)]
    #[test]
    fn user_lookup_round_trips_the_current_user() {
        let uid = unsafe { libc::geteuid() };
        let user = user_by_uid(uid).expect("当前用户应能查到 passwd");
        assert_eq!(user.uid, uid);
        assert!(!user.name.is_empty());
        assert!(
            user.home.is_absolute(),
            "home 应是绝对路径：{}",
            user.home.display()
        );
        let by_name = user_by_name(&user.name).expect("按名字也能查到");
        assert_eq!(by_name.uid, uid);
    }

    /// 非 root 手动跑 gwlinkd（开发态）时不能覆盖用户环境，保持旧行为。
    #[cfg(unix)]
    #[test]
    fn resolve_is_a_passthrough_for_a_non_root_process() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = temp_dir("resolve-passthrough");
        let path = dir.join("gwlinkd.toml");
        std::fs::write(&path, format!("state_dir = \"{}\"\n", dir.display())).expect("write");
        let config = Config::load(&path).expect("load config");
        let runtime = resolve(&config);
        assert!(
            runtime.env.is_empty(),
            "非 root 不应注入环境：{:?}",
            runtime.env
        );
        assert!(runtime.compose_version.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// rootless docker：没有显式 context、默认 socket 也不存在时，自动指向用户 socket；
    /// 有显式 context 或默认 socket 时不干预。
    #[test]
    fn rootless_docker_host_only_when_no_context_or_system_socket() {
        let dir = temp_dir("rootless");
        let xdg = dir.join("run-user");
        std::fs::create_dir_all(&xdg).expect("mkdir");
        std::fs::write(xdg.join("docker.sock"), "").expect("fake socket");
        let config_dir = dir.join("docker-config");
        std::fs::create_dir_all(&config_dir).expect("mkdir");
        let missing_root = dir.join("no-such-root.sock");

        let expected = format!("unix://{}", xdg.join("docker.sock").display());
        assert_eq!(
            rootless_docker_host(&xdg, &config_dir, &missing_root).as_deref(),
            Some(expected.as_str())
        );

        // 用户显式配了 context：不能用 DOCKER_HOST 盖掉它。
        std::fs::write(
            config_dir.join("config.json"),
            "{\"currentContext\":\"colima\"}",
        )
        .expect("write config");
        assert_eq!(rootless_docker_host(&xdg, &config_dir, &missing_root), None);

        // 系统默认 socket 存在：docker CLI 自己会用，不注入。
        std::fs::write(&missing_root, "").expect("fake root socket");
        std::fs::remove_file(config_dir.join("config.json")).expect("remove config");
        assert_eq!(rootless_docker_host(&xdg, &config_dir, &missing_root), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 用户没有 `~/.docker` 时不能注入一个空的 DOCKER_CONFIG（会改变 docker 的默认配置行为）。
    #[cfg(unix)]
    #[test]
    fn docker_config_is_only_set_when_the_user_has_one() {
        let dir = temp_dir("no-docker-config");
        let home = dir.join("home");
        write_script(
            &home.join(".local/bin/docker"),
            "if [ \"$1\" = compose ] && [ \"$2\" = version ]; then\n\
             echo 'Docker Compose version fake'\n\
             exit 0\n\
             fi\n\
             exit 0",
        );
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };
        let runtime = resolve_with_path(
            &user,
            &dir.join("plugins"),
            home.join(".local/bin").display().to_string(),
        );
        assert!(runtime.compose_version.is_some(), "{runtime:?}");
        assert!(
            !runtime.env.iter().any(|(key, _)| key == "DOCKER_CONFIG"),
            "没有 ~/.docker 就不应设置 DOCKER_CONFIG：{:?}",
            runtime.env
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 连 docker 都找不到时：不报错崩溃，留下可诊断的 note（gops 之后仍可执行自己的报错）。
    #[cfg(unix)]
    #[test]
    fn resolve_without_docker_notes_it_but_still_passes_home() {
        let dir = temp_dir("no-docker");
        let home = dir.join("home");
        std::fs::create_dir_all(&home).expect("mkdir");
        let user = RuntimeUser {
            uid: 501,
            name: "alice".to_string(),
            home: home.clone(),
        };
        let runtime = resolve_with_path(&user, &dir.join("plugins"), String::new());
        assert!(runtime.docker.is_none());
        assert!(runtime.compose_version.is_none());
        assert!(
            runtime.notes.iter().any(|note| note.contains("docker")),
            "{:?}",
            runtime.notes
        );
        assert!(
            runtime
                .env
                .iter()
                .any(|(key, value)| { key == "HOME" && value == &home.display().to_string() }),
            "{:?}",
            runtime.env
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
