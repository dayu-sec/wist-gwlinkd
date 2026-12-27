//! `wist-gwlinkd`：网关栈在 **host 侧** 的常驻，代表本机网关栈与 `WistCenter` 维持一条
//! **独立于网关容器**的控制链路：注册 / 心跳上报 / 客户端证书续期 / 升级取指令与回执。
//!
//! 网关对中心做 **mTLS**：注册/轮换时本机生成密钥对、只交 CSR，中心签出客户端证书；
//! 长期身份 = 证书 + 私钥（私钥永不出本机），取代旧的对称 bearer `rt_`。
//!
//! 与 `wist-agentd` 同构：常驻 + 诊断 + 判死 + 驱动升级。**判死与诊断共用同一判据**
//! （见 [`state::heartbeat_is_fresh`] / [`state::UPGRADER_DEAD_AFTER`]）—— 这是「判定」与
//! 「诊断」永不打架的关键。
//!
//! 背景与决策见 CR-003（`wist-design/doc/design/foundation/cross-repo-issues.md`）。

pub mod agent_ca;
pub mod agent_package;
pub mod center;
pub mod certificate;
pub mod config;
pub mod deps;
pub mod docker_runtime;
pub mod doctor;
pub mod error;
pub mod executor;
pub mod gateway_agents;
pub mod gateway_proxy;
pub mod host_mode;
pub mod identity;
pub mod knowledge_package;
pub mod link_request;
pub mod linkd_status;
// NOTE(hand-added): 运行日志（`[log]` 段）已抽到共享 crate `wist-log`。
pub mod selfreport;
pub mod service;
pub mod single_instance;
pub mod state;
// 仅供 crate 内部（gops 系统根解析）：不对外暴露。
mod sys_root;
pub mod target;
pub mod task_log;
pub mod tool_install;
pub mod unlink;
pub mod upgrade;
pub mod weak_password_dictionary;
pub mod wparse_env;
pub mod wparse_relay;

/// 当前版本（由 gx 同步 `Cargo.toml` / `version.txt`）。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 缺省配置路径（`WIST_GWLINKD_CONFIG` 可覆盖）。
pub const DEFAULT_CONFIG_PATH: &str = "gwlinkd.toml";

/// 跨 crate / 进程边界统一的错误载体与 reason 词汇（见模块注释）。
pub use error::{
    CenterError, CenterReason, CenterResult, ConfigError, ConfigReason, ConfigResult, GwlinkdError,
    GwlinkdReason, GwlinkdResult, ServiceError, ServiceReason, ServiceResult, StateError,
    StateReason, StateResult, UpgradeError, UpgradeReason, UpgradeResult, logged_op,
};
