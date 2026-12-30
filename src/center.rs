//! 连 `WistCenter` 的客户端：link-upstream / register / status / credentials:renew / upgrade-plan / upgrade-result。
//!
//! 本进程是**网关客户端证书/私钥的唯一持有者** —— 全边缘只此一处与中心对话。长期身份走 **mTLS**
//! （客户端证书），取代旧的对称 bearer `rt_`；wire 类型全部来自 `wist-control`（模型生成）。

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_error::prelude::*;
use wist_control::{
    AgentStatusAcceptedReturned, DateTime, GatewayCredentialBundle, GatewayEnrollmentResult,
    GatewayInitialConfig, GatewayStatusAccepted, GatewayUpgradePlan, RegisterGateway,
    RenewGatewayCredential, ReportAgentStatus, ReportGatewayStatus, ReportGatewayUpgradeResult,
};

use crate::error::{CenterError, CenterReason, CenterResult};
use crate::gateway_proxy::{ProxyRequest, ProxyResponse};

/// 单次请求超时（避免中心/网关半死把常驻循环卡死）。
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// 中心签回的网关 agent CA 中间证书（`POST /api/v1/gateway/agent-ca` 响应）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SignedAgentCa {
    pub gateway_id: String,
    pub certificate_pem: String,
    #[serde(default)]
    pub not_before: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
    /// 签发它的中心 CA-G 根证书 PEM（可选，老中心不带）。
    #[serde(default)]
    pub root_certificate_pem: Option<String>,
}

/// 建 HTTP 客户端：带超时；给了 `trust_bundle`（PEM）则作为**自定义信任锚**（自签中心证书时必需）。
pub fn build_http_client(trust_bundle: Option<&Path>) -> CenterResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(HTTP_TIMEOUT);
    if let Some(path) = trust_bundle {
        let pem = std::fs::read(path).source_err(
            CenterReason::Io,
            format!("读取信任锚失败 {}", path.display()),
        )?;
        let cert = reqwest::Certificate::from_pem(&pem).source_raw_err(
            CenterReason::Http,
            format!("解析信任锚失败 {}", path.display()),
        )?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .source_raw_err(CenterReason::Http, "建 HTTP 客户端失败")
        .map_err(CenterError::from)
}

/// 建 **mTLS** HTTP 客户端：信任锚同上，另挂网关客户端证书/私钥（`identity_pem` = 证书 + 私钥 PEM）。
///
/// 已注册的网关面调用（status / renew / upgrade-plan / upgrade-result）都用这个客户端：
/// 中心在握手期验客户端证书（CA-G）后认人。
pub fn build_mtls_http_client(
    trust_bundle: Option<&Path>,
    identity_pem: &str,
) -> CenterResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(HTTP_TIMEOUT);
    if let Some(path) = trust_bundle {
        let pem = std::fs::read(path).source_err(
            CenterReason::Io,
            format!("读取信任锚失败 {}", path.display()),
        )?;
        let cert = reqwest::Certificate::from_pem(&pem).source_raw_err(
            CenterReason::Http,
            format!("解析信任锚失败 {}", path.display()),
        )?;
        builder = builder.add_root_certificate(cert);
    }
    let identity = reqwest::Identity::from_pem(identity_pem.as_bytes())
        .source_raw_err(CenterReason::Http, "加载客户端证书/私钥失败")?;
    builder = builder.identity(identity);
    builder
        .build()
        .source_raw_err(CenterReason::Http, "建 mTLS HTTP 客户端失败")
        .map_err(CenterError::from)
}

/// link-upstream 的响应壳（中心侧 `InitialConfigReturned`）：配置 + 置备态一次性 RegistToken。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LinkUpstreamReturned {
    pub config: GatewayInitialConfig,
    /// 置备路径：RegistToken 明文；已初始化路径：`None`。
    pub regist_token: Option<String>,
}

/// 一条从 Center 命令队列拉到的命令。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WparseCommand {
    pub command_id: String,
    /// `proxy`（wparse 管理面转发，缺省）/ `diagnose`（本机体检）。
    /// 老中心不带这个键 → 按 `proxy` 处理。
    #[serde(default = "default_command_kind")]
    pub kind: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// 租约到期时间（中心下发，ISO8601）。
    pub lease_expires_at: String,
}

fn default_command_kind() -> String {
    "proxy".to_string()
}

impl WparseCommand {
    /// 是否控制类命令（不走 wparse 管理面）。
    pub fn is_control(&self) -> bool {
        self.kind != "proxy"
    }
}

/// 取制品用的 HTTP 客户端**把手**（而不是 client 快照）。
///
/// **为什么是把手**：凭据续期会重建 client（旧客户端证书在中心侧作废）。升级驱动与工具安装器
/// 在进程启动时装配、活到进程结束 —— 直接存 `reqwest::Client` 就会一直用**续期前**的证书：
/// 状态上报 / 拉计划 / 回执走新 client 一切正常，唯独「取包」在 TLS 握手期被中心拒，reqwest 报
/// `error sending request`（且不带原因）。2026-11-16 现场即此：13:45 升级成功 → 14:18 续期
/// （`event=CredentialRenewed`）→ 17:06 起每次取包必失败，重试也一样。
///
/// 所以长生命周期组件拿 [`ArtifactClient`]，续期后由主循环 [`ArtifactClient::set`] 一次，两边同步生效。
#[derive(Clone, Debug)]
pub struct ArtifactClient(Arc<Mutex<reqwest::Client>>);

impl ArtifactClient {
    /// 以当前 client 建把手。
    pub fn new(client: reqwest::Client) -> Self {
        Self(Arc::new(Mutex::new(client)))
    }

    /// 当前 client 的**克隆句柄**：reqwest 的 `Client` 克隆共享底层连接池，很便宜。
    ///
    /// 锁只在克隆时持有一瞬（不跨 await）- 每次取件读一次，续期后立刻生效。
    pub fn get(&self) -> reqwest::Client {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// 换 client（续期 / 重建后调用）。
    pub fn set(&self, client: reqwest::Client) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = client;
    }
}

impl From<reqwest::Client> for ArtifactClient {
    fn from(client: reqwest::Client) -> Self {
        Self::new(client)
    }
}

/// 中心客户端。
#[derive(Debug, Clone)]
pub struct CenterClient {
    endpoint: String,
    http: reqwest::Client,
}

impl CenterClient {
    /// 以控制中心 endpoint 建客户端（`endpoint` 形如 `https://center.example`）。
    ///
    /// **不**接自定义信任锚；需要自签锚时用 [`build_http_client`] + [`CenterClient::with_client`]。
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(HTTP_TIMEOUT)
                .build()
                .unwrap_or_default(),
        }
    }

    /// 以既有 HTTP 客户端建（供注入超时 / 信任锚）。
    pub fn with_client(endpoint: impl Into<String>, http: reqwest::Client) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    /// 规则发布命令：`GET /api/v1/gateway/commands?gateway_id=…&limit=1`。
    ///
    /// `204 No Content` = 当前没有待执行命令。
    pub async fn poll_wparse_command(
        &self,
        gateway_id: &str,
    ) -> CenterResult<Option<WparseCommand>> {
        let url = format!("{}/api/v1/gateway/commands", self.endpoint);
        let response = self
            .http
            .get(url)
            .query(&[("gateway_id", gateway_id), ("limit", "1")])
            .header("accept", "application/json")
            .send()
            .await
            .source_raw_err(CenterReason::Http, "commands 请求失败")?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        decode(response, "commands").await.map(Some)
    }

    /// 规则发布命令结果：`POST /api/v1/gateway/commands/{id}/result`。
    ///
    /// 失败时带上任务日志目录 + 摘要（有界、写入时已脱敏），中心落库后可回给调用方。
    // 参数就是这条回执的线上字段（多一个少一个都变契约）—— 拆结构只会让调用点多一层包装。
    #[allow(clippy::too_many_arguments)]
    pub async fn report_wparse_command_result(
        &self,
        command_id: &str,
        status_code: u16,
        body: &str,
        error: Option<&str>,
        task_id: Option<&str>,
        log_dir: Option<&str>,
        log_excerpt: Option<&str>,
    ) -> CenterResult<()> {
        let url = format!(
            "{}/api/v1/gateway/commands/{}/result",
            self.endpoint, command_id
        );
        let response = self
            .http
            .post(url)
            .json(&serde_json::json!({
                "status_code": status_code,
                "body": body,
                "error": error,
                "task_id": task_id,
                "log_dir": log_dir,
                "log_excerpt": log_excerpt,
            }))
            .send()
            .await
            .source_raw_err(CenterReason::Http, "command result 请求失败")?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        Err(CenterReason::Http.err(format!(
            "command result 失败（{status}）：{}",
            body_head(&text)
        )))
    }

    /// 取一条中心下发的网关代理请求（长轮询）。`None` = 本次窗口没有。
    pub async fn poll_proxy_request(
        &self,
        gateway_id: &str,
        wait: Duration,
    ) -> CenterResult<Option<ProxyRequest>> {
        let url = format!("{}/api/v1/gateway/proxy-requests", self.endpoint);
        let response = self
            .http
            .get(url)
            .query(&[("gateway_id", gateway_id)])
            .header("accept", "application/json")
            .timeout(wait + Duration::from_secs(10))
            .send()
            .await
            .source_raw_err(CenterReason::Http, "proxy-requests 请求失败")?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        decode(response, "proxy-requests").await.map(Some)
    }

    /// 回填一条网关代理请求的结果。
    pub async fn report_proxy_result(
        &self,
        request_id: &str,
        result: &ProxyResponse,
    ) -> CenterResult<()> {
        let url = format!(
            "{}/api/v1/gateway/proxy-requests/{}/result",
            self.endpoint, request_id
        );
        let response = self
            .http
            .post(url)
            .json(result)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "proxy result 请求失败")?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        Err(CenterReason::Http.err(format!(
            "proxy result 失败（{status}）：{}",
            body_head(&text)
        )))
    }

    /// 控制中心 endpoint（无尾斜杠）。
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// 取制品的 HTTP 客户端（与中心调用同源：带信任锚 / 客户端证书）。
    ///
    /// 无状态工具安装取制品（中心派生的制品地址）复用它 —— **自签中心**也能拉（制品端点本身不鉴权）。
    pub fn artifact_http_client(&self) -> reqwest::Client {
        self.http.clone()
    }

    /// 链接上级：`GET /api/v1/gateway/link-upstream?gateway_id=`。
    ///
    /// **只用于首跑置备**（本地还没有客户端证书时）：`Bearer <link>` +
    /// `X-Gateway-Identity-Token: <ident_>`。已注册后不再调此端点（直接走 mTLS）。
    pub async fn link_upstream(
        &self,
        gateway_id: &str,
        bearer: &str,
        identity_token: Option<&str>,
    ) -> CenterResult<LinkUpstreamReturned> {
        let url = format!("{}/api/v1/gateway/link-upstream", self.endpoint);
        let mut request = self
            .http
            .get(url)
            .query(&[("gateway_id", gateway_id)])
            .bearer_auth(bearer)
            .header("accept", "application/json");
        if let Some(identity) = identity_token {
            request = request.header("X-Gateway-Identity-Token", identity);
        }
        let response = request
            .send()
            .await
            .source_raw_err(CenterReason::Http, "link-upstream 请求失败")?;
        decode(response, "link-upstream").await
    }

    /// 注册：`POST /api/v1/gateway/register`（消费 RegistToken；中心用 CA-G 按 CSR 签客户端证书）。
    ///
    /// `public_base_url` = 网关**对外域名**（由自述面取，见 [`crate::selfreport`]）；取不到传 `None`
    /// （首次注册时网关可能还没起来）—— 中心容忍缺该字段。
    pub async fn register(
        &self,
        enrollment_token: &str,
        instance_id: &str,
        certificate_signing_request: &str,
        public_base_url: Option<&str>,
    ) -> CenterResult<GatewayEnrollmentResult> {
        let url = format!("{}/api/v1/gateway/register", self.endpoint);
        let payload = RegisterGateway {
            enrollment_token: enrollment_token.to_string(),
            instance_id: instance_id.to_string(),
            public_base_url: public_base_url.map(str::to_string),
            certificate_signing_request: certificate_signing_request.to_string(),
            requested_at: DateTime::now(),
        };
        let response = self
            .http
            .post(url)
            .json(&payload)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "register 请求失败")?;
        decode(response, "register").await
    }

    /// 周期上报：`POST /api/v1/gateway/status`（客户端证书 mTLS 鉴权，身份在客户端里）。
    ///
    /// 回执带**中心权威期望的业务身份**（`desired_business_identity`）：命令丢失 / 离线 /
    /// 重启后，网关据此自己补齐（设计 §11.1）。旧中心不带该字段 → `None`。
    pub async fn report_status(
        &self,
        payload: &ReportGatewayStatus,
        light_enabled: Option<bool>,
    ) -> CenterResult<GatewayStatusAccepted> {
        let url = format!("{}/api/v1/gateway/status", self.endpoint);
        let mut request = self.http.post(url).json(payload);
        if let Some(enabled) = light_enabled {
            request = request.header(
                "X-Wist-Light-Enabled",
                if enabled { "true" } else { "false" },
            );
        }
        let response = request
            .send()
            .await
            .source_raw_err(CenterReason::Http, "status 请求失败")?;
        decode(response, "status").await
    }

    /// 上报 agent 明细：`POST /api/v1/gateway/agents/status`（客户端证书 mTLS 鉴权）。
    ///
    /// 报文为契约 `ReportAgentStatus`（`gateway_id` + `agents`）。返回中心回执（含 `agents_accepted`）。
    pub async fn report_agent_status(
        &self,
        payload: &ReportAgentStatus,
    ) -> CenterResult<AgentStatusAcceptedReturned> {
        let url = format!("{}/api/v1/gateway/agents/status", self.endpoint);
        let response = self
            .http
            .post(url)
            .json(payload)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "agents/status 请求失败")?;
        decode(response, "agents/status").await
    }

    /// 轮换：`POST /api/v1/gateway/credentials:renew`（以当前证书证明身份 + 新 CSR → 新证书；旧证书作废）。
    pub async fn renew_credential(
        &self,
        gateway_id: &str,
        current_certificate_serial: &str,
        certificate_signing_request: &str,
    ) -> CenterResult<GatewayCredentialBundle> {
        let url = format!("{}/api/v1/gateway/credentials:renew", self.endpoint);
        let payload = RenewGatewayCredential {
            gateway_id: gateway_id.to_string(),
            current_certificate_serial: current_certificate_serial.to_string(),
            certificate_signing_request: certificate_signing_request.to_string(),
            requested_at: DateTime::now(),
        };
        let response = self
            .http
            .post(url)
            .json(&payload)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "renew 请求失败")?;
        decode(response, "renew").await
    }

    /// 给本机网关的 agent CA 公钥签中间证书：`POST /api/v1/gateway/agent-ca`（mTLS）。
    ///
    /// 返回中心 CA-G 签的中间 CA 证书 PEM（`中心 CA-G → 网关 agent CA`）以及签发它的
    /// 根证书 PEM（`root_certificate_pem`）。
    pub async fn sign_agent_ca(&self, csr_pem: &str) -> CenterResult<SignedAgentCa> {
        let url = format!("{}/api/v1/gateway/agent-ca", self.endpoint);
        let response = self
            .http
            .post(url)
            .json(&serde_json::json!({ "csr_pem": csr_pem }))
            .send()
            .await
            .source_raw_err(CenterReason::Http, "agent-ca 签名请求失败")?;
        decode(response, "agent-ca").await
    }

    /// 取升级目标：`GET /api/v1/gateway/upgrade-plan?gateway_id=&platform=`（客户端证书 mTLS 鉴权）。
    ///
    /// `platform` 为本机 target-triple（见 [`crate::target::HostTarget::target_triple`]）：
    /// 中心据此挑**平台匹配**的制品下发地址。多平台组件（`galaxy-ops` / `galaxy-flow`）不声明
    /// 平台，中心无从判定，只会拿到错平台制品 —— 在架构护栏处拒装、升级直接失败。
    pub async fn get_upgrade_plan(
        &self,
        gateway_id: &str,
        platform: Option<&str>,
    ) -> CenterResult<GatewayUpgradePlan> {
        let url = format!("{}/api/v1/gateway/upgrade-plan", self.endpoint);
        let mut query: Vec<(&str, &str)> = vec![("gateway_id", gateway_id)];
        if let Some(platform) = platform {
            query.push(("platform", platform));
        }
        let response = self
            .http
            .get(url)
            .query(&query)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "upgrade-plan 请求失败")?;
        decode(response, "upgrade-plan").await
    }

    /// 升级回执：`POST /api/v1/gateway/upgrade-result`（客户端证书 mTLS 鉴权）。
    ///
    /// body 是中心侧 `ReportGatewayUpgradeResult`（**含必填 `gateway_id` / `reported_at`**，
    /// 不能直接发本地 `UpgradeRecord` —— 否则中心反序列化失败）。
    ///
    /// **失败时**带上任务日志摘要（有界、写入时已脱敏），中心落库后管理面可直接展开看；
    /// 成功时不带 —— 没必要为一次正常升级传 8 KiB 现场。
    pub async fn report_upgrade_result(
        &self,
        gateway_id: &str,
        record: &crate::state::UpgradeRecord,
    ) -> CenterResult<()> {
        let url = format!("{}/api/v1/gateway/upgrade-result", self.endpoint);
        let log_dir = record.log_dir.clone();
        let log_excerpt = match (record.status.as_str(), log_dir.as_deref()) {
            ("failed", Some(dir)) => crate::task_log::excerpt_from_dir(
                std::path::Path::new(dir),
                crate::task_log::EXCERPT_LIMIT,
            ),
            _ => None,
        };
        let payload = ReportGatewayUpgradeResult {
            gateway_id: gateway_id.to_string(),
            work_id: record.work_id.clone(),
            from_version: record.from_version.clone(),
            to_version: record.to_version.clone(),
            step: record.step.clone(),
            status: record.status.clone(),
            detail: record.detail.clone(),
            task_id: record.task_id.clone(),
            log_dir,
            log_excerpt,
            reported_at: wist_control::DateTime::now(),
        };
        let response = self
            .http
            .post(url)
            .json(&payload)
            .send()
            .await
            .source_raw_err(CenterReason::Http, "upgrade-result 请求失败")?;
        let _: serde_json::Value = decode(response, "upgrade-result").await?;
        Ok(())
    }
}

/// 解码响应：401/403 → [`CenterReason::Unauthorized`]；其它非 2xx → [`CenterReason::Http`]；
/// 解析失败 → [`CenterReason::Decode`]。
async fn decode<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    what: &str,
) -> CenterResult<T> {
    let status = response.status();
    let body = response
        .text()
        .await
        .source_raw_err(CenterReason::Http, format!("读取 {what} 响应体失败"))?;
    if !status.is_success() {
        let message = match error_envelope(&body) {
            Some((code, message)) => format!("{what} 失败（{status}）[{code}]：{message}"),
            None => format!("{what} 失败（{status}）：{}", body_head(&body)),
        };
        return Err(
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                CenterReason::Unauthorized.err(message)
            } else {
                CenterReason::Http.err(message)
            },
        );
    }
    serde_json::from_str(&body).map_err(|err| {
        CenterReason::Decode.err(format!(
            "解析 {what} 响应失败: {err}；原文：{}",
            body_head(&body)
        ))
    })
}

/// 从中心错误体里取出 `{ "error": { code, message } }` 信封；非信封（旧式纯文本）→ None。
///
/// 中心 0.8 起错误体统一为该信封。`code` 一并折进 detail，好让按子原因的判断
/// （如 `detail_contains("certificate_required")`）继续成立。
fn error_envelope(body: &str) -> Option<(String, String)> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let error = value.get("error")?;
    let code = error
        .get("code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let message = error
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if code.is_empty() && message.is_empty() {
        return None;
    }
    Some((code.to_string(), message.to_string()))
}

/// 响应体在错误 detail（进而进日志）里只留前 [`BODY_HEAD_CHARS`] 个字符。
///
/// 中心信任，但整段 body 会导致：本机日志被内部串刷屏 / 无界增长。按**字符**边界切，不切坏 UTF-8。
const BODY_HEAD_CHARS: usize = 512;

fn body_head(body: &str) -> String {
    if body.chars().count() <= BODY_HEAD_CHARS {
        return body.to_string();
    }
    let mut head: String = body.chars().take(BODY_HEAD_CHARS).collect();
    head.push('…');
    head
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 起一个一次性 HTTP 服务器，回固定响应；返回其 `http://127.0.0.1:<port>`。
    async fn one_shot_server(status: &'static str, body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0_u8; 2048];
                let _ = socket.read(&mut buffer).await;
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        format!("http://{addr}")
    }

    /// 同 [`one_shot_server`]，但把收到的原始请求回传（断言 query 参数用）。
    async fn one_shot_server_capturing(
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buffer[..read]).to_string());
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (format!("http://{addr}"), rx)
    }

    /// 取件把手：`set` 之后 `get()` 立刻是新 client（凭据续期场景）。
    #[tokio::test]
    async fn an_artifact_client_handle_swaps_the_underlying_client() {
        // 旧 client：取不了件（模拟续期前、已被中心作废的那一份）。
        let stale = reqwest::Client::builder()
            .https_only(true)
            .build()
            .expect("client");
        let handle = ArtifactClient::new(stale);
        let url = one_shot_server("200 OK", "payload").await;

        let failed = wist_artifact::source::read_source_with_client(
            &handle.get(),
            &url,
            1 << 20,
            Duration::from_secs(5),
        )
        .await;
        assert!(failed.is_err(), "旧 client 不该取得到");

        handle.set(reqwest::Client::new());
        let bytes = wist_artifact::source::read_source_with_client(
            &handle.get(),
            &url,
            1 << 20,
            Duration::from_secs(5),
        )
        .await
        .expect("换过 client 后应取到");
        assert_eq!(bytes, b"payload");
    }

    #[tokio::test]
    async fn upgrade_plan_declares_the_local_platform_to_the_center() {
        let (endpoint, request) = one_shot_server_capturing(
            "200 OK",
            r#"{"gateway_id":"gw-1","has_plan":false,"plan_id":null,"component":null,"to_version":null}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let _ = client
            .get_upgrade_plan("gw-1", Some("aarch64-apple-darwin"))
            .await
            .expect("plan");
        let request = request.await.expect("request captured");
        assert!(request.contains("gateway_id=gw-1"), "{request}");
        assert!(
            request.contains("platform=aarch64-apple-darwin"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn upgrade_plan_parses_a_success_response() {
        let endpoint =
            one_shot_server("200 OK", r#"{"gateway_id":"gw-1","has_plan":false,"plan_id":null,"component":null,"to_version":null}"#)
                .await;
        let client = CenterClient::new(endpoint);
        let plan = client.get_upgrade_plan("gw-1", None).await.expect("plan");
        assert!(!plan.has_plan);
        assert_eq!(plan.gateway_id, "gw-1");
        assert!(plan.action.is_none());
        assert!(plan.artifact_sha256.is_none());
    }

    /// 升级目标读出**动作**与**摘要**（发布 ②：agent 包下发）；缺省则 `None`。
    #[tokio::test]
    async fn upgrade_plan_reads_the_action_and_digest() {
        let endpoint = one_shot_server(
            "200 OK",
            r#"{"gateway_id":"gw-1","has_plan":true,"plan_id":"plan-1","component":"wist-agentd","to_version":"0.1.9","artifact_url":"https://c/wist-agentd-0.1.9-aarch64-apple-darwin.tar.gz","action":"push-agent-package","artifact_sha256":"sha256:deadbeef"}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let plan = client.get_upgrade_plan("gw-1", None).await.expect("plan");
        assert!(plan.has_plan);
        assert_eq!(plan.component.as_deref(), Some("wist-agentd"));
        assert_eq!(plan.action.as_deref(), Some("push-agent-package"));
        assert_eq!(plan.artifact_sha256.as_deref(), Some("sha256:deadbeef"));
    }

    #[tokio::test]
    async fn a_401_is_classified_as_unauthorized_not_just_other() {
        // 响应体刻意含 "401" —— 旧子串匹配会误判，类型化后不会。
        let endpoint =
            one_shot_server("401 Unauthorized", r#"{"error":"invalid rt_401 token"}"#).await;
        let client = CenterClient::new(endpoint);
        let err = client
            .get_upgrade_plan("gw-1", None)
            .await
            .expect_err("must fail");
        assert!(err.is_unauthorized(), "{err}");
    }

    /// 中心的 `{ "error": { code, message } }` 信封：拆出 `code` / `message`，`code` 折进 detail
    /// （子原因判断仍成立），且不把整段 JSON 抄进错误文案。
    #[tokio::test]
    async fn a_center_error_envelope_is_unwrapped() {
        let endpoint = one_shot_server(
            "401 Unauthorized",
            r#"{"error":{"code":"certificate_required","message":"gateway identity rejected: certificate_required","severity":"warning"}}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let err = client
            .report_status(&status_payload(), None)
            .await
            .expect_err("must fail");
        assert!(err.is_unauthorized(), "{err}");
        let rendered = err.to_string();
        assert!(rendered.contains("certificate_required"), "{rendered}");
        assert!(
            err.detail_contains("certificate_required"),
            "子原因判断应仍成立: {rendered}"
        );
        assert!(!rendered.contains("severity"), "信封原文外泄: {rendered}");
    }

    #[tokio::test]
    async fn a_500_is_not_unauthorized() {
        let endpoint = one_shot_server("500 Internal Server Error", r#"{"error":"boom"}"#).await;
        let client = CenterClient::new(endpoint);
        let err = client
            .report_status(&status_payload(), None)
            .await
            .expect_err("must fail");
        assert!(!err.is_unauthorized(), "{err}");
    }

    /// 上报必须带 **gwlinkd 自身**版本：中心页面靠它与 gops / gx 并排展示；
    /// `version` 是网关（容器）的，两者不能混（以前只报后者，宿主常驻版本在中心不可见）。
    #[tokio::test]
    async fn the_status_report_carries_the_gwlinkd_version() {
        let (endpoint, captured) = capture_server(
            "200 OK",
            r#"{"gateway_id":"gw-1","instance_id":"gw-1/boot-1","accepted_at":"2026-10-25T00:00:00Z"}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        client
            .report_status(&status_payload(), None)
            .await
            .expect("report");

        let request = captured.await.expect("request");
        assert!(
            request.contains(&format!("\"gwlinkd_version\":\"{}\"", crate::VERSION)),
            "缺 gwlinkd 自身版本：{request}"
        );
        assert!(
            request.contains("\"version\":\"0.1.15\""),
            "网关（容器）版本要照旧上报：{request}"
        );
    }

    /// 回执里的**中心期望身份**要能被解析出来（命令丢失 / 离线补偿的入口）；
    /// 旧中心不带该字段 → `None`，不报错。
    #[tokio::test]
    async fn status_receipt_surfaces_the_desired_business_identity() {
        let endpoint = one_shot_server(
            "200 OK",
            r#"{"gateway_id":"gw-1","instance_id":"gw-1/boot-1","accepted_at":"2026-10-25T00:00:00Z","desired_business_identity":{"tenant_id":"tenant-acme","revision":3}}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let accepted = client
            .report_status(&status_payload(), None)
            .await
            .expect("report");
        let desired = accepted.desired_business_identity.expect("desired");
        assert_eq!(desired.tenant_id, "tenant-acme");
        assert_eq!(desired.revision, 3);
    }

    #[tokio::test]
    async fn status_receipt_tolerates_a_center_without_a_desired_identity() {
        let endpoint = one_shot_server(
            "200 OK",
            r#"{"gateway_id":"gw-1","instance_id":"gw-1/boot-1","accepted_at":"2026-10-25T00:00:00Z"}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let accepted = client
            .report_status(&status_payload(), None)
            .await
            .expect("report");
        assert!(accepted.desired_business_identity.is_none());
    }

    #[test]
    fn build_mtls_http_client_rejects_a_bad_identity() {
        assert!(build_mtls_http_client(None, "not a pem").is_err());
    }

    #[test]
    fn build_mtls_http_client_accepts_a_real_certificate_and_key() {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .expect("cert");
        let pem = format!("{}\n{}", cert.pem(), key.serialize_pem());
        assert!(build_mtls_http_client(None, &pem).is_ok());
    }

    fn status_payload() -> ReportGatewayStatus {
        ReportGatewayStatus {
            gateway_id: "gw-1".into(),
            instance_id: "gw-1/boot-1".into(),
            public_base_url: Some("https://gw.example.com".into()),
            deployment_mode: Some("self".into()),
            version: "0.1.15".into(),
            gops_version: None,
            gx_version: None,
            gwlinkd_version: Some(crate::VERSION.into()),
            tenant_id: None,
            binding_revision: None,
            status: "online".into(),
            health: "ok".into(),
            memory_bytes: None,
            cpu_percent: None,
            reported_at: wist_control::DateTime::now(),
            uptime_seconds: None,
            agent_count: None,
            online_agents: None,
            offline_agents: None,
            last_seen_lag_seconds: None,
            store_bytes: None,
            ingest_accepted_total: None,
            ingest_rejected_total: None,
            last_ingest_at: None,
            memory_total_bytes: None,
            load_1m: None,
            load_5m: None,
            load_15m: None,
            disk_usage_percent: None,
            disk_total_bytes: None,
            disk_available_bytes: None,
        }
    }

    /// 起一次性服务器，回固定响应并**捕获完整请求**；返回 (endpoint, 请求文本句柄)。
    async fn capture_server(
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let mut request = Vec::new();
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0_u8; 4096];
                // 读到无数据（50ms 静默）为止：小请求一次读全，含 body。
                loop {
                    match tokio::time::timeout(Duration::from_millis(50), socket.read(&mut buffer))
                        .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => request.extend_from_slice(&buffer[..n]),
                        Ok(Err(_)) => break,
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
            String::from_utf8_lossy(&request).to_string()
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn link_upstream_sends_gateway_id_bearer_and_identity_header() {
        let (endpoint, captured) = capture_server(
            "200 OK",
            r#"{"config":{"gateway_id":"gw-1","control_center_endpoint":"https://c","trust_bundle":null,"server_tls_required":false,"protocol_version":"1.0","enrollment_token_id":"e1"},"regist_token":"reg_xyz"}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let returned = client
            .link_upstream("gw-1", "link_tok", Some("ident_xyz"))
            .await
            .expect("ok");
        assert_eq!(returned.regist_token.as_deref(), Some("reg_xyz"));
        let request = captured.await.expect("request");
        let lower = request.to_lowercase();
        assert!(
            lower.starts_with("get /api/v1/gateway/link-upstream?gateway_id=gw-1"),
            "{request}"
        );
        assert!(
            lower.contains("authorization: bearer link_tok"),
            "{request}"
        );
        assert!(
            lower.contains("x-gateway-identity-token: ident_xyz"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn register_posts_enrollment_token_instance_id_and_csr() {
        let (endpoint, captured) = capture_server(
            "200 OK",
            r#"{"status":"accepted","gateway_id":"gw-1","instance_id":"inst-1","credential_id":"c1","initial_config":"v1","credential_bundle":{"credential_id":"c1","gateway_id":"gw-1","instance_id":"inst-1","certificate":"-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n","ca_bundle":null,"issued_at":"2026-10-04T00:00:00Z","not_before":"2026-10-04T00:00:00Z","not_after":"2026-11-04T00:00:00Z"}}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let result = client
            .register(
                "reg_tok",
                "inst-1",
                "-----BEGIN CERTIFICATE REQUEST-----\nQ\n-----END CERTIFICATE REQUEST-----\n",
                Some("https://gw.example.com"),
            )
            .await
            .expect("ok");
        assert!(
            result
                .credential_bundle
                .certificate
                .contains("BEGIN CERTIFICATE")
        );
        assert_eq!(result.credential_bundle.gateway_id, "gw-1");
        let request = captured.await.expect("request");
        assert!(
            request
                .to_lowercase()
                .starts_with("post /api/v1/gateway/register"),
            "{request}"
        );
        assert!(
            request.contains("reg_tok")
                && request.contains("inst-1")
                && request.contains("certificate_signing_request")
                && request.contains("public_base_url")
                && request.contains("https://gw.example.com"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn renew_credential_parses_the_new_certificate_bundle() {
        let (endpoint, capture) = capture_server(
            "200 OK",
            r#"{"credential_id":"c2","gateway_id":"gw-1","instance_id":null,"certificate":"-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n","ca_bundle":null,"issued_at":"2026-10-04T00:00:00Z","not_before":"2026-10-04T00:00:00Z","not_after":"2026-12-04T00:00:00Z"}"#,
        )
        .await;
        let client = CenterClient::new(endpoint);
        let bundle = client
            .renew_credential(
                "gw-1",
                "01ab",
                "-----BEGIN CERTIFICATE REQUEST-----\nQ\n-----END CERTIFICATE REQUEST-----\n",
            )
            .await
            .expect("ok");
        assert!(bundle.certificate.contains("BEGIN CERTIFICATE"));
        let request = capture.await.expect("request");
        assert!(
            request.contains("current_certificate_serial")
                && request.contains("01ab")
                && request.contains("certificate_signing_request"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn report_upgrade_result_posts_the_center_contract() {
        let (endpoint, captured) = capture_server("200 OK", r#"{}"#).await;
        let client = CenterClient::new(endpoint);
        let record = crate::state::UpgradeRecord {
            work_id: "w-1".into(),
            from_version: "0.1.0".into(),
            to_version: "0.1.16".into(),
            step: "verify".into(),
            status: "done".into(),
            detail: "ok".into(),
            log_dir: None,
            task_id: None,
        };
        client
            .report_upgrade_result("gw-1", &record)
            .await
            .expect("ok");
        let request = captured.await.expect("request");
        assert!(
            request
                .to_lowercase()
                .starts_with("post /api/v1/gateway/upgrade-result"),
            "{request}"
        );
        // body 必须是中心侧 ReportGatewayUpgradeResult（含必填 gateway_id / reported_at）——
        // 直接发 UpgradeRecord 会被中心 422 拒掉。
        let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: wist_control::ReportGatewayUpgradeResult = serde_json::from_str(body)
            .unwrap_or_else(|err| panic!("body 不是合法回执: {err}; {body}"));
        assert_eq!(sent.gateway_id, "gw-1");
        assert_eq!(sent.work_id, "w-1");
        assert_eq!(sent.status, "done");
        // 成功回执不带现场（不浪费 8 KiB 带宽）。
        assert!(sent.log_dir.is_none());
        assert!(sent.log_excerpt.is_none());
    }

    #[tokio::test]
    async fn failed_upgrade_result_carries_the_log_excerpt() {
        let dir =
            std::env::temp_dir().join(format!("wist-gwlinkd-report-{}-failed", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("events.jsonl"), "{\"phase\":\"done\"}\n").unwrap();
        std::fs::write(dir.join("output.log"), "executor exit status: 1\n").unwrap();

        let (endpoint, captured) = capture_server("200 OK", r#"{}"#).await;
        let client = CenterClient::new(endpoint);
        let record = crate::state::UpgradeRecord {
            work_id: "w-2".into(),
            from_version: "0.1.0".into(),
            to_version: "0.1.16".into(),
            step: "install".into(),
            status: "failed".into(),
            detail: "executor exit status: 1".into(),
            log_dir: Some(dir.display().to_string()),
            task_id: Some("upgrade-w-2-20261020-143000".into()),
        };
        client
            .report_upgrade_result("gw-1", &record)
            .await
            .expect("ok");

        let request = captured.await.expect("request");
        let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: wist_control::ReportGatewayUpgradeResult = serde_json::from_str(body)
            .unwrap_or_else(|err| panic!("body 不是合法回执: {err}; {body}"));
        assert_eq!(sent.status, "failed");
        assert_eq!(sent.task_id.as_deref(), Some("upgrade-w-2-20261020-143000"));
        assert_eq!(
            sent.log_dir.as_deref(),
            Some(dir.display().to_string().as_str())
        );
        let excerpt = sent.log_excerpt.unwrap_or_default();
        assert!(excerpt.contains("executor exit status: 1"), "{excerpt}");
        assert!(excerpt.contains("# events"), "{excerpt}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn poll_wparse_command_returns_none_on_204() {
        let base = one_shot_server("204 No Content", "").await;
        let client = CenterClient::with_client(base, reqwest::Client::new());
        let command = client
            .poll_wparse_command("gw-1")
            .await
            .expect("poll succeeds");
        assert!(command.is_none());
    }

    #[tokio::test]
    async fn poll_wparse_command_parses_body_and_sends_gateway_id() {
        let body = r#"{"command_id":"cmd_1","method":"POST","path":"/admin/v1/reloads/model","body":{"group":"models"},"lease_expires_at":"2026-10-19T00:00:00Z"}"#;
        let (base, captured) = one_shot_server_capturing("200 OK", body).await;
        let client = CenterClient::with_client(base, reqwest::Client::new());

        let command = client
            .poll_wparse_command("gw-1")
            .await
            .expect("poll succeeds")
            .expect("one command");
        assert_eq!(command.command_id, "cmd_1");
        assert_eq!(command.method, "POST");
        assert_eq!(command.path, "/admin/v1/reloads/model");
        assert_eq!(
            command.body.as_ref().and_then(|v| v.get("group")),
            Some(&serde_json::json!("models"))
        );

        let request = captured.await.expect("captured");
        assert!(
            request.starts_with("GET /api/v1/gateway/commands?"),
            "{request}"
        );
        assert!(request.contains("gateway_id=gw-1"), "{request}");
        assert!(request.contains("limit=1"), "{request}");
    }

    #[tokio::test]
    async fn report_wparse_command_result_posts_status_body_and_error() {
        let (base, captured) = one_shot_server_capturing("204 No Content", "").await;
        let client = CenterClient::with_client(base, reqwest::Client::new());

        client
            .report_wparse_command_result(
                "cmd_1",
                200,
                r#"{"accepted":true}"#,
                None,
                None,
                None,
                None,
            )
            .await
            .expect("report succeeds");

        let request = captured.await.expect("captured");
        assert!(
            request.starts_with("POST /api/v1/gateway/commands/cmd_1/result "),
            "{request}"
        );
        let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: serde_json::Value = serde_json::from_str(body)
            .unwrap_or_else(|err| panic!("body 不是合法 JSON: {err}; {body}"));
        assert_eq!(sent["status_code"], 200);
        assert_eq!(sent["body"], r#"{"accepted":true}"#);
        assert!(sent["error"].is_null());
        assert!(sent["log_excerpt"].is_null());
    }

    #[tokio::test]
    async fn failed_wparse_result_carries_the_log_pointer_and_excerpt() {
        let (base, captured) = one_shot_server_capturing("204 No Content", "").await;
        let client = CenterClient::with_client(base, reqwest::Client::new());

        client
            .report_wparse_command_result(
                "cmd_2",
                502,
                "",
                Some("wparse 上游返回 502"),
                Some("wparse-cmd_2-20261020-143000"),
                Some("/var/lib/gwlinkd/tasks/wparse-cmd_2-20261020"),
                Some("# output\n< transport error (3 ms)"),
            )
            .await
            .expect("report succeeds");

        let request = captured.await.expect("captured");
        let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: serde_json::Value = serde_json::from_str(body).expect("json");
        assert_eq!(sent["status_code"], 502);
        assert_eq!(sent["task_id"], "wparse-cmd_2-20261020-143000");
        assert_eq!(
            sent["log_dir"],
            "/var/lib/gwlinkd/tasks/wparse-cmd_2-20261020"
        );
        assert!(
            sent["log_excerpt"]
                .as_str()
                .unwrap_or_default()
                .contains("transport error"),
            "{sent}"
        );
    }

    /// agent 明细上报：`POST /api/v1/gateway/agents/status`，body 是契约 `ReportAgentStatus`
    /// （`gateway_id` + `agents`）；中心回执解析出 `agents_accepted`。
    #[tokio::test]
    async fn report_agent_status_posts_the_center_contract() {
        let (endpoint, captured) =
            capture_server("200 OK", r#"{"gateway_id":"gw-1","agents_accepted":2}"#).await;
        let client = CenterClient::new(endpoint);
        let agent = |agent_id: &str, status: &str| wist_control::AgentRuntimeStatus {
            agent_id: agent_id.into(),
            instance_id: format!("inst-{agent_id}"),
            version: "0.4.0".into(),
            status: status.into(),
            health: "healthy".into(),
            last_seen_at: DateTime::now(),
            memory_bytes: Some(1024),
            cpu_percent: Some(1.5),
            admin_latency_ms: Some(8),
            node_id: Some("node-1".into()),
            hostname: Some("host-1".into()),
            ip_addresses: Some(vec!["en0 192.168.1.5/24".into()]),
            data_manifest: None,
            investigations: Vec::new(),
            investigation_runtime: None,
        };
        let payload = ReportAgentStatus {
            gateway_id: "gw-1".into(),
            agents: vec![agent("agent-1", "online"), agent("agent-2", "offline")],
        };
        let accepted = client.report_agent_status(&payload).await.expect("ok");
        assert_eq!(accepted.agents_accepted, 2);
        let request = captured.await.expect("request");
        assert!(
            request
                .to_lowercase()
                .starts_with("post /api/v1/gateway/agents/status"),
            "{request}"
        );
        let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: ReportAgentStatus = serde_json::from_str(body)
            .unwrap_or_else(|err| panic!("body 不是合法契约: {err}; {body}"));
        assert_eq!(sent.gateway_id, "gw-1");
        assert_eq!(sent.agents.len(), 2);
        assert_eq!(sent.agents[0].agent_id, "agent-1");
        // 机器身份随报文一起走：中心页据此显示“这是哪台机器”。
        assert_eq!(sent.agents[0].hostname.as_deref(), Some("host-1"));
        assert_eq!(
            sent.agents[0].ip_addresses.as_deref(),
            Some(&["en0 192.168.1.5/24".to_string()][..])
        );
    }
}
