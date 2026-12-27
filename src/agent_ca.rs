//! 网关 agent CA 的**中心中间证书**同步（暴露面灯塔 A 方案）。
//!
//! 背景：网关本地有一把自签 agent CA（`identity/gateway/{public,private}/agent-ca.*`）给
//! agent 签客户端证书。共享互联网灯塔只信**中心 CA-G**一棵锚；为了让它能验任意客户网关
//! 签发的 agent 证书，中心 CA-G 给网关的 agent CA 公钥签一张中间证书：
//!
//! ```text
//! 中心 CA-G → 网关 agent CA（center-signed，SAN=wist://gateway/<id>）→ agent leaf
//! ```
//!
//! 本模块负责把 stack 侧生成的 `agent-ca.csr.pem` 送到中心签回 `agent-ca.center.pem`；
//! 网关（容器）签发 agent 证书时会把这张中间证书拼进 `certificate` 链（见
//! `wist-gateway` 的 `certificate_with_chain`）。gwlinkd 是宿主侧唯一有中心 mTLS 身份的
//! 常驻进程，所以由它来做这件事。

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use x509_parser::prelude::FromDer;

use crate::center::CenterClient;
use crate::config::Config;

/// 栈侧生成的 agent CA CSR（与 `agent-ca.{crt,key}.pem` 同目录）。
pub const AGENT_CA_CSR_FILE: &str = "agent-ca.csr.pem";
/// 中心 CA-G 签回的 agent CA 中间证书（与 CSR 同目录）。
pub const AGENT_CA_CENTER_CERT_FILE: &str = "agent-ca.center.pem";
/// 中间证书剩余有效期低于该阈值时重新向中心签一次（秒；30 天）。
pub const RENEW_LEAD_SECONDS: i64 = 30 * 24 * 60 * 60;

/// 一次同步的结果（给主循环打日志用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedCaOutcome {
    /// 找不到网关身份目录（非标准布局 / 配置缺失）：什么都不做。
    NotApplicable(String),
    /// 栈侧还有没生成 `agent-ca.csr.pem`：等 `init-gateway.sh` 落盘。
    NoCsr,
    /// 已有中间证书且仍在有效期 / 属于本网关：无需重签。
    UpToDate {
        gateway_id: String,
        not_after: String,
    },
    /// 已向中心签名并落盘。
    Signed {
        gateway_id: String,
        not_after: String,
    },
}

/// 定位 `<stack>/identity/gateway/public`。
fn gateway_public_dir(config: &Config) -> Option<PathBuf> {
    // 发布态：identity_dir = <stack>/identity/gwlinkd → 上两级是 <stack>。
    if let Some(identity_root) = config.identity_dir().parent() {
        let candidate = identity_root.join("gateway").join("public");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    // 兜底：从 gops 工程根解析系统根。
    if let Ok(system_root) = crate::sys_root::control_workdir(config) {
        let candidate = system_root.join("identity").join("gateway").join("public");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

/// 解析已有中间证书（`agent-ca.center.pem`）：返回 `(gateway_id, not_after_unix)`。
fn parse_signed_ca(pem: &str) -> Option<(Option<String>, i64)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(&pem.contents).ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let gateway_id = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|san| {
            san.value.general_names.iter().find_map(|name| {
                if let x509_parser::prelude::GeneralName::URI(uri) = name {
                    uri.strip_prefix("wist://gateway/")
                        .filter(|id| !id.is_empty())
                        .map(str::to_string)
                } else {
                    None
                }
            })
        });
    Some((gateway_id, not_after))
}

/// 原子写（先临时文件再 rename），权限 `0640` + 属组 = 目标文件所在目录的属组。
pub(crate) fn write_cert_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("创建目录失败 {}：{err}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content).map_err(|err| format!("写入失败 {}：{err}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(parent) = path.parent()
            && let Ok(meta) = std::fs::metadata(parent)
        {
            let _ = std::os::unix::fs::chown(&tmp, None, Some(meta.gid()));
        }
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    }
    std::fs::rename(&tmp, path).map_err(|err| format!("落盘失败 {}：{err}", path.display()))?;
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn rfc3339_from_unix(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| seconds.to_string())
}

/// 确保本网关的 agent CA 有一张由中心 CA-G 签发的有效中间证书。
pub async fn ensure_signed(
    config: &Config,
    client: &CenterClient,
) -> Result<SignedCaOutcome, String> {
    let Some(public_dir) = gateway_public_dir(config) else {
        return Ok(SignedCaOutcome::NotApplicable(
            "no identity/gateway/public under gwlinkd identity_dir".to_string(),
        ));
    };
    let csr_path = public_dir.join(AGENT_CA_CSR_FILE);
    if !csr_path.is_file() {
        return Ok(SignedCaOutcome::NoCsr);
    }
    let cert_path = public_dir.join(AGENT_CA_CENTER_CERT_FILE);
    let gateway_id = config.gateway_id.trim().to_string();
    if gateway_id.is_empty() {
        return Ok(SignedCaOutcome::NotApplicable(
            "gateway_id is not configured".to_string(),
        ));
    }
    let now = unix_now();
    if let Ok(existing) = std::fs::read_to_string(&cert_path)
        && let Some((cert_gateway, not_after)) = parse_signed_ca(&existing)
        && cert_gateway.as_deref() == Some(gateway_id.as_str())
        && not_after > now + RENEW_LEAD_SECONDS
    {
        return Ok(SignedCaOutcome::UpToDate {
            gateway_id,
            not_after: rfc3339_from_unix(not_after),
        });
    }
    let csr = std::fs::read_to_string(&csr_path)
        .map_err(|err| format!("读取 {} 失败：{err}", csr_path.display()))?;
    let signed = client
        .sign_agent_ca(csr.trim())
        .await
        .map_err(|err| format!("向中心签 agent CA 失败：{err}"))?;
    if signed.gateway_id.trim() != gateway_id {
        return Err(format!(
            "中心签回的 gateway_id 不匹配：got {:?} want {:?}",
            signed.gateway_id, gateway_id
        ));
    }
    let mut pem = signed.certificate_pem.trim_end().to_string();
    pem.push('\n');
    if let Some((_, not_after)) = parse_signed_ca(&pem)
        && not_after <= now
    {
        return Err("中心签回的 agent CA 已过期".to_string());
    }
    write_cert_atomic(&cert_path, &pem)?;
    let not_after = parse_signed_ca(&pem)
        .map(|(_, ts)| rfc3339_from_unix(ts))
        .unwrap_or_else(|| "unknown".to_string());
    Ok(SignedCaOutcome::Signed {
        gateway_id,
        not_after,
    })
}

/// 给主循环用的默认再检查间隔（秒）：已签好时 6 小时；没有 CSR / 不适用时 1 小时。
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// 没 CSR / 不适用时的再检查间隔。
pub const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
