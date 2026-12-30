"""lan-hub：部署于树莓派 dc-pi Tailscale/局域网内网的极简本地面板。"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from lan_hub.config import ConfigError, HubConfig

__version__ = "0.1.0"


def build_parser() -> argparse.ArgumentParser:
    """构建命令行解析器，支持 --version、--check-config 与 serve 子命令。"""
    parser = argparse.ArgumentParser(
        prog="lan-hub",
        description="部署于 dc-pi 内网/Tailnet 的极简本地监控与 WOL 面板",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="从环境变量加载并校验配置边界后退出",
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("serve", help="启动 HTTP/SSE 内网本地面板服务")
    return parser


def _load_validated_config() -> HubConfig:
    config = HubConfig.from_env()
    config.validate()
    return config


def main(argv: Sequence[str] | None = None) -> int:
    """CLI 入口。"""
    args = build_parser().parse_args(argv)
    if args.check_config:
        try:
            config = _load_validated_config()
        except ConfigError as exc:
            print(f"[config-error] {exc}")
            return 2
        print(
            f"[config-ok] bind={config.host}:{config.port} "
            f"tls={config.tls_enabled} auth_mode={config.auth_mode} "
            f"upsnap={config.upsnap_url}"
        )
        return 0

    if args.command == "serve":
        try:
            config = _load_validated_config()
        except ConfigError as exc:
            print(f"[config-error] {exc}")
            return 2
        from lan_hub.server import LanHubService

        service = LanHubService(config)
        service.run_forever()
        return 0

    build_parser().print_help()
    return 0
