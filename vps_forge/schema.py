"""Pydantic configuration schema and validation for vps-forge."""

from __future__ import annotations

import copy
import re
import uuid as uuid_mod
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

VALID_MODULES: tuple[str, ...] = ("docker_base", "caddy_tls", "proxy_stack", "monitor")
_DOCKER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_POSIX_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_INT_MODULE_FIELDS = frozenset(
    {
        "port",
        "http_port",
        "https_port",
        "listen_port",
        "public_port",
        "local_socks_port",
        "health_port",
        "scrape_interval_sec",
    }
)


def deep_merge_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override dictionary onto a copy of base."""
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge_dicts(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def reject_bool_int_fields(data: dict[str, Any], prefix: str = "") -> None:
    """Reject bool values passed to integer schema fields before Pydantic coerces True -> 1."""
    for field in _INT_MODULE_FIELDS:
        if field in data and isinstance(data[field], bool):
            loc = f"{prefix}.{field}" if prefix else field
            raise ValueError(f"{loc}: 整数端口/数值字段不接受布尔值 ({data[field]!r})")
    up = data.get("upstream_proxy")
    if isinstance(up, dict):
        up_prefix = f"{prefix}.upstream_proxy" if prefix else "upstream_proxy"
        reject_bool_int_fields(up, prefix=up_prefix)


def _reject_bool_int(v: Any) -> Any:
    """Reject bool values before Pydantic coerces True -> 1 / False -> 0."""
    if v is True or v is False:
        raise ValueError(f"整数端口/数值字段不接受布尔值 ({v!r})")
    return v


def _validate_posix_username(v: str, field_name: str) -> str:
    """Validate POSIX username (non-empty, no whitespace/colons/newlines)."""
    if any(ch.isspace() for ch in v) or ":" in v or not _POSIX_USER_RE.fullmatch(v):
        raise ValueError(
            f"{field_name} 必须为合法 POSIX 用户名（小写字母或下划线开头，仅含 [a-z0-9_-]，且不含空白/冒号）: {v!r}"
        )
    return v


class PortRule(BaseModel):
    """Firewall port rule."""

    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535)
    proto: Literal["tcp", "udp"] = "tcp"

    @field_validator("port", mode="before")
    @classmethod
    def _reject_bool_port(cls, v: Any) -> Any:
        return _reject_bool_int(v)


class GlobalConfig(BaseModel):
    """Global provisioning baseline applied across all nodes."""

    model_config = ConfigDict(extra="forbid")

    admin_user: str = "ops"
    timezone: str = "UTC"
    enable_bbr: bool = True
    swap_size_mb: int = Field(default=2048, ge=0)
    rollback_timeout_sec: int = Field(default=180, ge=60, le=600)

    @field_validator("swap_size_mb", "rollback_timeout_sec", mode="before")
    @classmethod
    def _reject_bool_ints(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("admin_user")
    @classmethod
    def _validate_admin_user(cls, v: str) -> str:
        return _validate_posix_username(v, "global.admin_user")


class CaddyTlsConfig(BaseModel):
    """Caddy HTTPS reverse proxy / masquerade site module configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    domain: str = "localhost"
    email: str | None = None
    tls_mode: Literal["acme", "internal", "off"] = "acme"
    mode: Literal["reverse_proxy", "masquerade", "both"] = "reverse_proxy"
    upstream: str = "127.0.0.1:8080"
    masquerade_root: str = "/srv/www"
    masquerade_title: str = "Welcome"
    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    image: str = "caddy:2-alpine"
    container_name: str = "vps-forge-caddy"

    @field_validator("http_port", "https_port", mode="before")
    @classmethod
    def _reject_bool_ports(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("image", "masquerade_title")
    @classmethod
    def _strip_text(cls, v: str) -> str:
        return v.strip()

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, v: str) -> str:
        if not v or any(ch.isspace() for ch in v):
            raise ValueError(f"caddy_tls.domain 不能为空或包含空白字符: {v!r}")
        return v

    @field_validator("upstream")
    @classmethod
    def _validate_upstream(cls, v: str) -> str:
        if any(ch.isspace() for ch in v):
            raise ValueError(f"caddy_tls.upstream 不能包含空白字符: {v!r}")
        return v

    @field_validator("container_name")
    @classmethod
    def _validate_container_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not _DOCKER_NAME_RE.fullmatch(cleaned):
            raise ValueError(f"caddy_tls.container_name 格式非法: {v!r}")
        return cleaned

    @field_validator("masquerade_root")
    @classmethod
    def _validate_masquerade_root(cls, v: str) -> str:
        if any(ch.isspace() for ch in v):
            raise ValueError(f"caddy_tls.masquerade_root 不能包含空白字符: {v!r}")
        if not v.startswith("/"):
            raise ValueError("caddy_tls.masquerade_root 必须是绝对路径（以 '/' 开头）")
        return v

    @field_validator("email")
    @classmethod
    def _validate_email(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned or "@" not in cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(f"caddy_tls.email 格式非法: {v!r}")
        return cleaned

    @model_validator(mode="after")
    def _validate_caddy_logic(self) -> CaddyTlsConfig:
        if not self.image:
            raise ValueError("caddy_tls.image 不能为空")
        if self.enabled:
            if self.tls_mode == "acme" and (
                not self.domain
                or self.domain.lower() in {"localhost", "127.0.0.1", "::1"}
                or any(ch.isspace() for ch in self.domain)
            ):
                raise ValueError(
                    "caddy_tls.tls_mode='acme' 时必须提供有效公网域名 domain（不能为 localhost 或空）"
                )
            if self.tls_mode != "off" and self.http_port == self.https_port:
                raise ValueError("caddy_tls.http_port 与 https_port 不能相同")
            if self.mode in ("reverse_proxy", "both") and not self.upstream:
                raise ValueError("caddy_tls.upstream 不能为空")
        return self


class UpstreamProxyConfig(BaseModel):
    """Upstream residential SOCKS/HTTP proxy configuration for chained egress."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["socks", "http"]
    host: str
    port: int = Field(ge=1, le=65535)
    username: str | None = None
    password: str | None = None

    @field_validator("port", mode="before")
    @classmethod
    def _reject_bool_port(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("upstream_proxy.host 不能为空或包含空白字符")
        return cleaned


class ProxyStackConfig(BaseModel):
    """sing-box proxy stack module configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    mode: Literal["standalone", "relay", "landing"] = "standalone"
    protocol: Literal["vless_ws", "trojan", "shadowsocks"] = "vless_ws"
    listen_host: str = "0.0.0.0"
    listen_port: int = Field(default=10443, ge=1, le=65535)
    ws_path: str = "/ws"
    public_host: str | None = None
    public_port: int | None = Field(default=None, ge=1, le=65535)
    landing_node: str | None = None
    upstream_proxy: UpstreamProxyConfig | None = None
    uuid: str | None = None
    password: str | None = None
    local_socks_port: int | None = Field(default=10808, ge=1, le=65535)
    image: str = "ghcr.io/sagernet/sing-box:v1.10.7"
    container_name: str = "vps-forge-proxy"

    @field_validator("listen_port", "public_port", "local_socks_port", mode="before")
    @classmethod
    def _reject_bool_ports(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("container_name")
    @classmethod
    def _validate_container_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not _DOCKER_NAME_RE.fullmatch(cleaned):
            raise ValueError(f"proxy_stack.container_name 格式非法: {v!r}")
        return cleaned

    @field_validator("listen_host", "image")
    @classmethod
    def _validate_nonempty_nospace(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(f"字段值不能为空或包含空白字符: {v!r}")
        return cleaned

    @field_validator("ws_path")
    @classmethod
    def _validate_ws_path(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned.startswith("/") or any(ch.isspace() for ch in cleaned):
            raise ValueError("proxy_stack.ws_path 必须以 '/' 开头且不能包含空白字符")
        return cleaned

    @field_validator("public_host")
    @classmethod
    def _validate_public_host(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("proxy_stack.public_host 不能为空或包含空白字符")
        return cleaned

    @field_validator("landing_node", "password")
    @classmethod
    def _validate_optional_nonempty(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("可选字段若显式配置则不能为空字符串")
        return cleaned

    @field_validator("uuid")
    @classmethod
    def _validate_uuid(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        try:
            return str(uuid_mod.UUID(cleaned))
        except ValueError as exc:
            raise ValueError(f"proxy_stack.uuid 格式非法: {v!r}") from exc

    @model_validator(mode="after")
    def _validate_proxy_logic(self) -> ProxyStackConfig:
        if self.local_socks_port is not None and self.local_socks_port == self.listen_port:
            raise ValueError("proxy_stack.local_socks_port 不能与 listen_port 相同")
        if self.enabled:
            if self.mode == "relay" and not self.landing_node:
                raise ValueError("proxy_stack.mode='relay' 时必须指定 landing_node")
            if self.mode != "relay" and self.landing_node is not None:
                raise ValueError("仅 proxy_stack.mode='relay' 时可设置 landing_node")
        return self


class MonitorConfig(BaseModel):
    """Node & container monitoring module configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    listen_host: str = "127.0.0.1"
    port: int = Field(default=9100, ge=1, le=65535)
    health_port: int = Field(default=9101, ge=1, le=65535)
    scrape_interval_sec: int = Field(default=15, ge=1, le=3600)
    check_containers: list[str] = Field(default_factory=list)
    image: str = "prom/node-exporter:v1.8.2"
    container_name: str = "vps-forge-monitor"

    @field_validator("port", "health_port", "scrape_interval_sec", mode="before")
    @classmethod
    def _reject_bool_ints(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("container_name")
    @classmethod
    def _validate_container_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not _DOCKER_NAME_RE.fullmatch(cleaned):
            raise ValueError(f"monitor.container_name 格式非法: {v!r}")
        return cleaned

    @field_validator("listen_host", "image")
    @classmethod
    def _validate_nonempty_nospace(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(f"字段值不能为空或包含空白字符: {v!r}")
        return cleaned

    @field_validator("check_containers")
    @classmethod
    def _validate_check_containers(cls, v: list[str]) -> list[str]:
        cleaned_list: list[str] = []
        for item in v:
            cleaned = item.strip()
            if not cleaned or not _DOCKER_NAME_RE.fullmatch(cleaned):
                raise ValueError(f"monitor.check_containers 包含非法容器名: {item!r}")
            cleaned_list.append(cleaned)
        return cleaned_list

    @model_validator(mode="after")
    def _validate_monitor_logic(self) -> MonitorConfig:
        if self.port == self.health_port:
            raise ValueError("monitor.port 与 health_port 不能相同")
        return self


class NodeConfig(BaseModel):
    """Declarative configuration for a single VPS node."""

    model_config = ConfigDict(extra="forbid")

    name: str
    role: str = "general"
    host: str
    initial_ssh_port: int = Field(default=22, ge=1, le=65535)
    target_ssh_port: int = Field(default=2222, ge=1, le=65535)
    initial_user: str = "root"
    ssh_private_key: str
    ssh_public_key: str
    allow_ports: list[PortRule] = Field(default_factory=list)
    modules: list[str] = Field(default_factory=lambda: ["docker_base"])
    caddy_tls: CaddyTlsConfig | None = None
    proxy_stack: ProxyStackConfig | None = None
    monitor: MonitorConfig | None = None
    module_vars: dict[str, Any] = Field(default_factory=dict)

    @field_validator("initial_ssh_port", "target_ssh_port", mode="before")
    @classmethod
    def _reject_bool_ssh_ports(cls, v: Any) -> Any:
        return _reject_bool_int(v)

    @field_validator("initial_user")
    @classmethod
    def _validate_initial_user(cls, v: str) -> str:
        return _validate_posix_username(v, "node.initial_user")

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not _NODE_NAME_RE.fullmatch(cleaned):
            raise ValueError(f"节点名格式非法（仅允许字母数字及 . _ -）: {v!r}")
        return cleaned

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("节点 host 不能为空或包含空白字符")
        return cleaned

    @field_validator("modules")
    @classmethod
    def _validate_modules(cls, v: list[str]) -> list[str]:
        invalid = [m for m in v if m not in VALID_MODULES]
        if invalid:
            raise ValueError(
                f"存在不支持的模块: {invalid}，有效值为 {', '.join(VALID_MODULES)}"
            )
        return list(dict.fromkeys(v))

    @field_validator("ssh_private_key", "ssh_public_key")
    @classmethod
    def expand_path(cls, v: str) -> str:
        """Expand user home directory, resolve path, and verify key is a regular file."""
        p = Path(v).expanduser().resolve()
        if not p.is_file():
            raise ValueError(f"密钥文件不存在或不是普通文件: {p}")
        return str(p)

    @model_validator(mode="after")
    def _validate_module_configs(self) -> NodeConfig:
        if "caddy_tls" in self.modules and self.caddy_tls is None:
            raise ValueError(
                "modules 包含 'caddy_tls' 时必须提供 caddy_tls 配置（指定有效 domain，或设置 tls_mode: internal/off）"
            )
        if "proxy_stack" in self.modules and self.proxy_stack is None:
            self.proxy_stack = ProxyStackConfig(mode="standalone")
        if "monitor" in self.modules and self.monitor is None:
            self.monitor = MonitorConfig()

        merged_mods: dict[str, dict[str, Any] | None] = {}
        for mod_name in TYPED_MODULE_MODELS:
            try:
                merged_mods[mod_name] = merge_node_module_dict(self, mod_name, validate=True)
            except ValidationError as exc:
                details = "; ".join(
                    f"{'.'.join(str(p) for p in err.get('loc', ())) or '<root>'}: "
                    f"{err.get('msg', '校验失败')}"
                    for err in exc.errors()
                )
                raise ValueError(
                    f"节点 {self.name} 的 module_vars.{mod_name} 配置无效: {details}"
                ) from exc

        active_mods = effective_node_modules(self, merged_mods)
        container_names: list[str] = []
        for mod_name in TYPED_MODULE_MODELS:
            merged = merged_mods[mod_name]
            if mod_name in active_mods and merged is not None and merged.get("enabled", False):
                container_names.append(str(merged["container_name"]))
        if len(container_names) != len(set(container_names)):
            raise ValueError(f"节点 {self.name} 启用模块的 container_name 不能重复: {container_names}")

        merged_caddy = merged_mods.get("caddy_tls")
        merged_ps = merged_mods.get("proxy_stack")
        if (
            "caddy_tls" in active_mods
            and "proxy_stack" in active_mods
            and merged_caddy is not None
            and merged_ps is not None
            and merged_caddy.get("enabled", False)
            and merged_ps.get("enabled", False)
            and merged_caddy.get("mode", "reverse_proxy") in ("reverse_proxy", "both")
        ):
            caddy_front_port = (
                merged_caddy.get("https_port", 443)
                if merged_caddy.get("tls_mode", "acme") != "off"
                else merged_caddy.get("http_port", 80)
            )
            endpoint_port = merged_ps.get("public_port") or merged_ps.get("listen_port", 10443)
            proto = merged_ps.get("protocol")
            if endpoint_port == caddy_front_port and proto in ("trojan", "shadowsocks"):
                raise ValueError(
                    f"节点 {self.name} 的 caddy_tls (mode={merged_caddy.get('mode')!r}, "
                    f"front_port={caddy_front_port}) 为 HTTP/WS 反向代理，不能与同端口 "
                    f"proxy_stack (protocol={proto!r}, endpoint_port={endpoint_port}) 复用；"
                    "请改用 protocol='vless_ws' 走 Caddy 反代，或将 trojan/shadowsocks "
                    "配置在独立的 listen_port/public_port（或改用 caddy_tls.mode='masquerade'）。"
                )

        return self


TYPED_MODULE_MODELS: dict[str, type[CaddyTlsConfig | ProxyStackConfig | MonitorConfig]] = {
    "caddy_tls": CaddyTlsConfig,
    "proxy_stack": ProxyStackConfig,
    "monitor": MonitorConfig,
}


def merge_node_module_dict(
    node: NodeConfig,
    module_name: str,
    *,
    validate: bool = True,
) -> dict[str, Any] | None:
    """Return module config dumped to dict with any dict override from module_vars merged."""
    has_override = module_name in node.module_vars
    override = node.module_vars.get(module_name)
    if validate and has_override and not isinstance(override, dict):
        raise ValueError(
            f"nodes.{node.name}.module_vars.{module_name} 必须为字典对象，当前为 {type(override).__name__}"
        )

    model = getattr(node, module_name, None)
    if model is None:
        return None
    base = model.model_dump(mode="json")
    if not isinstance(override, dict):
        return base

    model_cls = TYPED_MODULE_MODELS.get(module_name)
    if not validate or model_cls is None:
        return deep_merge_dicts(base, override)

    known_fields = set(model_cls.model_fields.keys())
    known_override = {k: v for k, v in override.items() if k in known_fields}
    extra_override = {k: v for k, v in override.items() if k not in known_fields}

    merged_known = deep_merge_dicts(base, known_override)
    reject_bool_int_fields(merged_known, prefix=f"nodes.{node.name}.module_vars.{module_name}")
    validated = model_cls.model_validate(merged_known)
    result = validated.model_dump(mode="json")
    for key, val in extra_override.items():
        result[key] = copy.deepcopy(val)
    return result


def effective_node_modules(
    node: NodeConfig,
    merged_mods: dict[str, dict[str, Any] | None] | None = None,
) -> list[str]:
    """Return active modules for a node, respecting per-module and module_vars enabled flags."""
    active: list[str] = []
    for mod in node.modules:
        if mod in TYPED_MODULE_MODELS:
            merged = (
                merged_mods.get(mod)
                if merged_mods is not None
                else merge_node_module_dict(node, mod, validate=False)
            )
            if merged is None or not merged.get("enabled", False):
                continue
        active.append(mod)
    return active


class ForgeConfig(BaseModel):
    """Top-level vps-forge configuration model."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    global_cfg: GlobalConfig = Field(alias="global")
    nodes: list[NodeConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_topology(self) -> ForgeConfig:
        seen_names: set[str] = set()
        for node in self.nodes:
            if node.name in seen_names:
                raise ValueError(f"存在重复的节点名称: {node.name}")
            seen_names.add(node.name)

        merged_proxies: dict[str, dict[str, Any] | None] = {}
        active_by_node: dict[str, list[str]] = {}
        for node in self.nodes:
            merged_ps = merge_node_module_dict(node, "proxy_stack", validate=True)
            merged_proxies[node.name] = merged_ps
            active_by_node[node.name] = effective_node_modules(
                node, {"proxy_stack": merged_ps}
            )

        for node in self.nodes:
            ps = merged_proxies[node.name]
            if (
                "proxy_stack" in active_by_node[node.name]
                and ps is not None
                and ps.get("enabled", False)
                and ps.get("mode") == "relay"
            ):
                target_name = ps.get("landing_node")
                if not target_name:
                    raise ValueError(
                        f"节点 {node.name} 的 proxy_stack.mode='relay' 时必须指定 landing_node"
                    )
                if target_name == node.name:
                    raise ValueError(f"节点 {node.name} 的 landing_node 不能指向自身")
                if target_name not in merged_proxies:
                    raise ValueError(
                        f"节点 {node.name} 的 landing_node={target_name!r} 在 nodes 中不存在"
                    )
                target_ps = merged_proxies[target_name]
                if (
                    "proxy_stack" not in active_by_node[target_name]
                    or target_ps is None
                    or not target_ps.get("enabled", False)
                ):
                    raise ValueError(
                        f"节点 {node.name} 指定的落地节点 {target_name!r} 未启用 proxy_stack 模块"
                    )
                target_mode = target_ps.get("mode")
                if target_mode not in ("landing", "standalone"):
                    raise ValueError(
                        f"节点 {node.name} 指定的落地节点 {target_name!r} 模式为 "
                        f"{target_mode!r}，不能作为 relay 落地目标"
                    )
        return self
