//! 「证书下发」的落盘器（中心公开证书 → 宿主侧身份目录）。
//!
//! 中心派下 `push-certificate` 计划（`GatewayUpgradePlan` 带 `component` = 证书类型、
//! `to_version` = 证书 DER 指纹、`certificate_pem` = 公开证书 PEM）：gwlinkd 核对指纹后
//! 原子落到本机身份目录（`config.identity_dir()`），供同机灯塔 / 网关投影使用。
//!
//! 落盘位置（相对 `identity_dir`）：
//!   - `center-ca-g` → `gateway-client-ca.pem`（中心 CA-G 根；共享灯塔验 agent 证书链的信任锚）
//!
//! **不接 `center-ca-s`（中心服务端 CA / `control-center.pem`）**：中心 TLS 的信任锚是
//! 接入（link / onboard）时建立的现场事实，不由发布计划下发（细节见
//! `wist_control::CERTIFICATE_KINDS` 的说明）；旧中心派来这类计划按未知类型 `failed`。
//!
//! 只收**公开证书**：私钥 / 节点凭据不走这条通道（那是注册 / 签发，不是分发）。

use std::path::Path;

use ring::digest::{SHA256, digest};
use x509_parser::prelude::FromDer;

use crate::error::{GwlinkdReason, GwlinkdResult};

/// 证书类型：中心 CA-G 根（与 `wist_control::CERTIFICATE_KIND_CENTER_CA_G` 同值）。
pub const CERT_CENTER_CA_G: &str = "center-ca-g";
/// 中心 CA-G 根在身份目录里的文件名。
pub const GATEWAY_CLIENT_CA_FILE: &str = "gateway-client-ca.pem";

/// 证书类型 → 落盘文件名；未知类型（含不再支持的 `center-ca-s`）返回 `None`。
pub fn destination_file_name(kind: &str) -> Option<&'static str> {
    match kind {
        CERT_CENTER_CA_G => Some(GATEWAY_CLIENT_CA_FILE),
        _ => None,
    }
}

/// 证书 PEM 的指纹：**第一张证书 DER 的 SHA-256**（小写 hex，与中心派生 `to_version` 同口径）。
pub fn certificate_fingerprint_sha256(pem: &str) -> Result<String, String> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.trim().as_bytes())
        .map_err(|err| format!("解析证书 PEM 失败：{err}"))?;
    x509_parser::prelude::X509Certificate::from_der(&parsed.contents)
        .map_err(|err| format!("解析证书 DER 失败：{err}"))?;
    Ok(hex_lower(digest(&SHA256, &parsed.contents).as_ref()))
}

/// 一次落盘的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateOutcome {
    /// 已写入（或替换）目标文件。
    Written {
        kind: String,
        file: String,
        fingerprint: String,
    },
    /// 内容已一致，未触碰文件（幂等）。
    Unchanged {
        kind: String,
        file: String,
        fingerprint: String,
    },
}

impl CertificateOutcome {
    /// 给回执 / 日志用的一行摘要。
    pub fn detail(&self) -> String {
        match self {
            Self::Written {
                kind,
                file,
                fingerprint,
            } => format!("证书已落盘：{kind} → {file}（fingerprint={fingerprint}）"),
            Self::Unchanged {
                kind,
                file,
                fingerprint,
            } => format!("证书已是最新：{kind} → {file}（fingerprint={fingerprint}）"),
        }
    }
}

/// 把中心下发的公开证书核对指纹后落到 `identity_dir`。
///
/// 未知类型 / 空载荷 / 指纹不符 / 解析失败 → `Err`（不落盘、不覆盖旧文件）。
pub fn apply(
    identity_dir: &Path,
    kind: &str,
    pem: &str,
    expected_fingerprint: Option<&str>,
) -> GwlinkdResult<CertificateOutcome> {
    let file_name = destination_file_name(kind.trim())
        .ok_or_else(|| GwlinkdReason::Certificate.err(format!("未知证书类型：{kind}")))?;
    let pem = pem.trim();
    if pem.is_empty() {
        return Err(GwlinkdReason::Certificate.err("中心未带证书载荷（certificate_pem）"));
    }
    let fingerprint =
        certificate_fingerprint_sha256(pem).map_err(|err| GwlinkdReason::Certificate.err(err))?;
    if let Some(expected) = expected_fingerprint
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let expected = expected
            .strip_prefix("sha256:")
            .unwrap_or(expected)
            .to_ascii_lowercase();
        if expected != fingerprint {
            return Err(GwlinkdReason::Certificate
                .err(format!("证书指纹不符：期望 {expected}，实得 {fingerprint}")));
        }
    }
    let path = identity_dir.join(file_name);
    if std::fs::read_to_string(&path)
        .ok()
        .is_some_and(|existing| existing.trim() == pem)
    {
        return Ok(CertificateOutcome::Unchanged {
            kind: kind.trim().to_string(),
            file: file_name.to_string(),
            fingerprint,
        });
    }
    let content = format!("{pem}\n");
    crate::agent_ca::write_cert_atomic(&path, &content)
        .map_err(|err| GwlinkdReason::Certificate.err(err))?;
    Ok(CertificateOutcome::Written {
        kind: kind.trim().to_string(),
        file: file_name.to_string(),
        fingerprint,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gwlinkd-certificate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    /// 自签测试证书（P-384）PEM + DER 指纹。
    fn self_signed_cert(cn: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("key");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.to_string());
        let cert = params.self_signed(&key).expect("cert");
        let pem = cert.pem();
        let fp = certificate_fingerprint_sha256(&pem).expect("fingerprint");
        (pem, fp)
    }

    #[test]
    fn destination_files_are_fixed_by_kind() {
        assert_eq!(
            destination_file_name(CERT_CENTER_CA_G),
            Some("gateway-client-ca.pem")
        );
        // 中心服务端 CA 不走发布计划下发（落盘仍在 trust_bundle 路径，由接入 / localize 管理）。
        assert_eq!(destination_file_name("center-ca-s"), None);
        assert_eq!(destination_file_name("unknown"), None);
    }

    #[test]
    fn writes_certificate_after_fingerprint_check_and_is_idempotent() {
        let dir = temp_dir("write");
        let (pem, fp) = self_signed_cert("Center CA G");
        let written = apply(&dir, CERT_CENTER_CA_G, &pem, Some(&fp)).expect("write");
        assert!(matches!(written, CertificateOutcome::Written { .. }));
        let path = dir.join("gateway-client-ca.pem");
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), pem.trim());

        let again = apply(&dir, CERT_CENTER_CA_G, &pem, Some(&fp)).expect("again");
        assert_eq!(
            again,
            CertificateOutcome::Unchanged {
                kind: CERT_CENTER_CA_G.to_string(),
                file: GATEWAY_CLIENT_CA_FILE.to_string(),
                fingerprint: fp,
            }
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_mismatched_fingerprint_without_writing() {
        let dir = temp_dir("bad-fp");
        let (pem, _) = self_signed_cert("Center CA G");
        let err = apply(&dir, CERT_CENTER_CA_G, &pem, Some(&"0".repeat(64)))
            .expect_err("fingerprint mismatch must fail");
        assert!(err.to_string().contains("指纹不符"), "{err}");
        assert!(
            !dir.join("gateway-client-ca.pem").exists(),
            "不符就不应落盘"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_unknown_kind_and_empty_payload() {
        let dir = temp_dir("invalid");
        let (pem, _) = self_signed_cert("Center CA G");
        let err = apply(&dir, "unknown", &pem, None).expect_err("unknown kind");
        assert!(err.to_string().contains("未知证书类型"), "{err}");
        let err = apply(&dir, "center-ca-s", &pem, None).expect_err("ca-s no longer pushed");
        assert!(err.to_string().contains("未知证书类型"), "{err}");
        let err = apply(&dir, CERT_CENTER_CA_G, "   ", None).expect_err("empty pem");
        assert!(err.to_string().contains("未带证书载荷"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
