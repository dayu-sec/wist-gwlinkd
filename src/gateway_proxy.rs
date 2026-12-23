//! 网关控制台代理中继：中心管理面经本常驻访问本机 gateway-api。
//!
//! 链路：Center 队列 ←长轮询（mTLS）→ gwlinkd ←回环 HTTPS→ gateway `gateway_self_endpoint`。
//! 维护授权码（`wmg_…`）由调用方带来、原样作为 `Authorization: Bearer` 转发给网关校验；
//! 本进程不持有、不缓存任何网关管理凭据。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use tokio::sync::Semaphore;

use crate::center::{CenterClient, build_http_client, build_mtls_http_client};
use crate::config::Config;
use crate::state;

/// 允许转发的路径前缀（与中心侧同一份白名单，纵深防御）。
const ALLOWED_PATH_PREFIXES: &[&str] = &["/api/v1/admin/"];
/// 明确禁止经代理访问的路径前缀：维护授权码只能在网关直连管理面签发/撤销。
const DENIED_PATH_PREFIXES: &[&str] = &["/api/v1/admin/maintenance-grants"];
/// 允许转发的非 `/admin/` 精确路径。
const ALLOWED_EXACT_PATHS: &[&str] = &[
    "/api/v1/agent/install-code",
    "/api/v1/agent/install-code/batch",
    "/api/v1/agent/install-code/batch/revoke",
    "/api/v1/version",
];
/// 允许转发的方法（与中心侧一致，排除 CONNECT / TRACE 及其他自定义方法）。
const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_path_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_value(bytes[index + 1])?;
            let low = hex_value(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decoded_proxy_path(raw_base: &str) -> Option<String> {
    if !raw_base.starts_with('/')
        || raw_base.contains('\\')
        || raw_base.contains('?')
        || raw_base.contains('#')
        || raw_base.contains("//")
        || raw_base.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return None;
    }
    let mut decoded = String::new();
    for (index, segment) in raw_base.split('/').enumerate() {
        if segment.is_empty() {
            if index == 0 {
                continue;
            }
            return None;
        }
        let segment = decode_path_segment(segment)?;
        if segment == "."
            || segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
            || segment.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return None;
        }
        decoded.push('/');
        decoded.push_str(&segment);
    }
    Some(decoded)
}

/// 转发路径是否允许（输入为原始 percent-encoded path，可带 query）。
pub fn proxy_path_allowed(path: &str) -> bool {
    let base = path.split_once('?').map_or(path, |(head, _)| head);
    let Some(decoded) = decoded_proxy_path(base) else {
        return false;
    };
    if DENIED_PATH_PREFIXES
        .iter()
        .any(|prefix| decoded.starts_with(prefix))
    {
        return false;
    }
    ALLOWED_PATH_PREFIXES
        .iter()
        .any(|prefix| decoded.starts_with(prefix))
        || ALLOWED_EXACT_PATHS.contains(&decoded.as_str())
}

/// 转发方法是否允许（与中心侧同一份白名单）。
pub fn proxy_method_allowed(method: &str) -> bool {
    ALLOWED_METHODS.contains(&method)
}

pub const DEFAULT_POLL_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_MAX_CONCURRENT: usize = 8;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRequest {
    pub id: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// 常驻任务：长轮询中心代理请求，转发到本机网关管理面。
pub async fn run(config: Config) {
    let section = config.gateway_proxy.clone();
    if !section.enabled {
        return;
    }
    let upstream = section
        .upstream
        .clone()
        .or_else(|| config.gateway_self_endpoint.clone())
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    if upstream.is_empty() {
        log::warn!("event=GatewayProxyDisabled reason=missing_upstream");
        return;
    }
    let ca = section
        .ca_file
        .clone()
        .or_else(|| config.gateway_self_ca.clone());
    let http = match build_http_client(ca.as_deref()) {
        Ok(client) => client,
        Err(err) => {
            log::error!("event=GatewayProxyDisabled reason=upstream_client error={err}");
            return;
        }
    };
    let poll_timeout = Duration::from_millis(
        section
            .poll_timeout_ms
            .unwrap_or(DEFAULT_POLL_TIMEOUT_MS)
            .clamp(2_000, 120_000),
    );
    let request_timeout = Duration::from_millis(
        section
            .request_timeout_ms
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS)
            .clamp(1_000, 120_000),
    );
    let max_concurrent = section
        .max_concurrent
        .unwrap_or(DEFAULT_MAX_CONCURRENT)
        .max(1);
    let permits = Arc::new(Semaphore::new(max_concurrent));
    let trust_bundle = config.trust_bundle.clone();
    let trust = trust_bundle.exists().then_some(trust_bundle.as_path());
    let mut cached_identity: Option<String> = None;
    let mut center: Option<CenterClient> = None;
    let mut backoff = Duration::ZERO;
    log::info!(
        "event=GatewayProxyStarted upstream={} poll_ms={}",
        upstream,
        poll_timeout.as_millis()
    );

    loop {
        let Some(credential) = state::load_credential(config.identity_dir()) else {
            tokio::time::sleep(poll_timeout).await;
            continue;
        };
        let identity_pem = credential.identity_pem();
        if cached_identity.as_deref() != Some(identity_pem.as_str()) {
            match build_mtls_http_client(trust, &identity_pem) {
                Ok(client) => {
                    center = Some(CenterClient::with_client(
                        config.control_center_endpoint.clone(),
                        client,
                    ));
                    cached_identity = Some(identity_pem);
                }
                Err(err) => {
                    log::warn!("event=GatewayProxyCenterClientFailed error={err}");
                    tokio::time::sleep(poll_timeout).await;
                    continue;
                }
            }
        }
        let Some(client) = center.as_ref() else {
            continue;
        };
        match client
            .poll_proxy_request(&config.gateway_id, poll_timeout)
            .await
        {
            Ok(Some(request)) => {
                backoff = Duration::ZERO;
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    return;
                };
                let client = client.clone();
                let http = http.clone();
                let upstream = upstream.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let response = forward(&http, &upstream, &request, request_timeout).await;
                    if let Err(err) = client.report_proxy_result(&request.id, &response).await {
                        log::warn!(
                            "event=GatewayProxyResultFailed request_id={} error={err}",
                            request.id
                        );
                    }
                });
            }
            Ok(None) => {
                backoff = Duration::ZERO;
            }
            Err(err) => {
                backoff = if backoff.is_zero() {
                    Duration::from_secs(1)
                } else {
                    (backoff * 2).min(Duration::from_secs(30))
                };
                log::warn!(
                    "event=GatewayProxyPollFailed backoff_ms={} error={err}",
                    backoff.as_millis()
                );
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

async fn forward(
    http: &reqwest::Client,
    upstream: &str,
    request: &ProxyRequest,
    timeout: Duration,
) -> ProxyResponse {
    let method = match reqwest::Method::from_bytes(request.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => {
            return failure(400, format!("invalid method `{}`", request.method));
        }
    };
    if matches!(method, reqwest::Method::CONNECT | reqwest::Method::TRACE) {
        return failure(403, format!("proxy method `{}` is not allowed", method));
    }
    if !proxy_method_allowed(method.as_str()) {
        return failure(403, format!("proxy method `{}` is not allowed", method));
    }
    if !proxy_path_allowed(&request.path) {
        return failure(403, "proxy path is not allowed".to_string());
    }
    let body = match base64::engine::general_purpose::STANDARD.decode(request.body_b64.as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => return failure(400, "invalid body encoding".to_string()),
    };
    let url = format!("{upstream}{}", request.path);
    let mut builder = http.request(method, url).timeout(timeout);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let response = match builder.body(body).send().await {
        Ok(response) => response,
        Err(err) => return failure(502, format!("gateway request failed: {err}")),
    };
    let status = response.status().as_u16();
    let mut headers = BTreeMap::new();
    for name in ["content-type", "retry-after", "content-disposition"] {
        if let Some(value) = response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
        {
            headers.insert(name.to_string(), value.to_string());
        }
    }
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(err) => {
            return ProxyResponse {
                status: 502,
                headers,
                body_b64: String::new(),
                error: Some(format!("read gateway response failed: {err}")),
            };
        }
    };
    ProxyResponse {
        status,
        headers,
        body_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        error: None,
    }
}

fn failure(status: u16, error: String) -> ProxyResponse {
    ProxyResponse {
        status,
        headers: BTreeMap::new(),
        body_b64: String::new(),
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_path_allowlist_blocks_loopback_and_traversal() {
        assert!(proxy_path_allowed("/api/v1/admin/agents"));
        assert!(proxy_path_allowed(
            "/api/v1/admin/agents/a-1/investigations?limit=1"
        ));
        assert!(proxy_path_allowed(
            "/api/v1/admin/agents/a%20b/investigations"
        ));
        assert!(proxy_path_allowed("/api/v1/admin/agents/a%3Fb"));
        assert!(proxy_path_allowed("/api/v1/admin/agents?limit=1"));
        assert!(proxy_path_allowed("/api/v1/agent/install-code"));
        assert!(proxy_path_allowed(
            "/api/v1/agent/install-code/batch/revoke"
        ));
        assert!(proxy_path_allowed("/api/v1/version"));

        assert!(!proxy_path_allowed("/api/v1/gateway/link-request"));
        assert!(!proxy_path_allowed("/api/v1/gateway/self-state"));
        assert!(!proxy_path_allowed("/api/v1/ingest/agent-facts"));
        assert!(!proxy_path_allowed("/api/v1/agent/initial-config"));
        assert!(!proxy_path_allowed("/api/v1/admin/../gateway/link-request"));
        assert!(!proxy_path_allowed(
            "/api/v1/admin/%2e%2e/gateway/link-request"
        ));
        assert!(!proxy_path_allowed("/api/v1/admin/%2e/agents"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%2Fb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%2fb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%5cb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%00b"));
        // 维护授权码只能网关直连管理面签发/撤销；代理纵深防御同样拒绝。
        assert!(!proxy_path_allowed("/api/v1/admin/maintenance-grants"));
        assert!(!proxy_path_allowed(
            "/api/v1/admin/maintenance-grants/mg-1/revoke"
        ));
        assert!(!proxy_path_allowed("/api/v1/admin/maintenance%2Dgrants"));
        assert!(!proxy_path_allowed("/api/v1/admin\\..\\gateway"));
        assert!(!proxy_path_allowed("/api/v1/admin//agents"));
        assert!(!proxy_path_allowed("/"));
        assert!(!proxy_path_allowed("/api/v1/agents"));
    }

    #[test]
    fn proxy_method_allowlist_matches_center() {
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
            assert!(proxy_method_allowed(method), "{method} 应允许");
        }
        for method in ["CONNECT", "TRACE", "get", "CUSTOM"] {
            assert!(!proxy_method_allowed(method), "{method} 应拒绝");
        }
    }

    fn forward_request(method: &str, path: &str) -> ProxyRequest {
        ProxyRequest {
            id: "req-1".to_string(),
            method: method.to_string(),
            path: path.to_string(),
            headers: BTreeMap::new(),
            body_b64: String::new(),
        }
    }

    #[tokio::test]
    async fn forward_rejects_disallowed_method_and_path_before_network() {
        let http = reqwest::Client::new();
        let timeout = Duration::from_millis(100);

        let response = forward(
            &http,
            "http://127.0.0.1:1",
            &forward_request("GET", "/api/v1/gateway/link-request"),
            timeout,
        )
        .await;
        assert_eq!(response.status, 403);
        assert!(response.error.is_some());

        let response = forward(
            &http,
            "http://127.0.0.1:1",
            &forward_request("CONNECT", "/api/v1/admin/agents"),
            timeout,
        )
        .await;
        assert_eq!(response.status, 403);
        assert!(response.error.is_some());

        let response = forward(
            &http,
            "http://127.0.0.1:1",
            &forward_request("GET", "/api/v1/admin/maintenance-grants"),
            timeout,
        )
        .await;
        assert_eq!(response.status, 403);
        assert!(response.error.is_some());

        let response = forward(
            &http,
            "http://127.0.0.1:1",
            &forward_request("CUSTOM", "/api/v1/admin/agents"),
            timeout,
        )
        .await;
        assert_eq!(response.status, 403);
        assert!(response.error.is_some());
    }
}
