"""lan-hub 前端静态契约：通知不得挤压主内容，工具外链统一由列表驱动。"""

from __future__ import annotations

from pathlib import Path
import re


HTML_PATH = Path(__file__).resolve().parents[1] / "src/lan_hub/static/index.html"
HTML = HTML_PATH.read_text(encoding="utf-8")


def _function(name: str) -> str:
    match = re.search(rf"^      function {re.escape(name)}\([^\n]*\) \{{\n(.*?)^      \}}", HTML, re.M | re.S)
    assert match, f"缺少函数 {name}"
    return match.group(1)


def test_topbar_has_accessible_notice_control_without_cloud_link_host() -> None:
    assert 'id="noticeBtn"' in HTML
    assert 'id="noticeBadge"' in HTML
    assert 'id="noticePanel"' in HTML
    assert 'aria-controls="noticePanel"' in HTML
    assert 'aria-expanded="false"' in HTML
    assert 'id="cloudChipHost"' not in HTML
    marker = re.search(r'<span[^>]*id="cloudStatusChip"[^>]*>', HTML)
    assert marker, "保留隐藏的云端状态标记以兼容既有静态契约"
    assert "hidden" in marker.group(0)
    assert "href=" not in marker.group(0)


def test_overview_only_renders_blocking_global_error_banner() -> None:
    overview = _function("renderOverview")
    banner = overview.split("const bannerHtml =", 1)[1].split(";", 1)[0]
    assert "state.globalError" in banner
    assert "banner is-danger" in banner
    assert "state.cloud" not in banner
    assert "state.warnings" not in banner
    assert "cloudAlertHtml" not in overview


def test_notice_center_models_and_persists_muting_by_id_and_signature() -> None:
    assert _function("buildActiveNotices")
    assert _function("renderNotices")
    assert _function("muteNotice")
    assert _function("restoreNotice")
    assert _function("syncNoticePanel")
    assert "lan_hub_muted_notices" in HTML
    assert "signature" in _function("buildActiveNotices")
    assert "last_checked_at" in _function("buildActiveNotices")
    assert "consecutive_failures" in _function("buildActiveNotices")
    assert "本地内网监控与 WOL 正常运行" in _function("buildActiveNotices")


def test_tool_links_share_one_list_and_safe_cloud_panel_rendering() -> None:
    tools = _function("buildToolLinks")
    nav = _function("renderNav")
    assert "monitor-panel" in tools
    assert "safeHttpUrl" in tools
    assert 'rel="noopener noreferrer"' in tools
    assert 'target="_blank"' in tools
    assert 'id: "monitor-panel"' in tools
    assert "data-tool" in _function("renderToolLink")
    assert "toolLinks.map" in nav
    assert nav.count("toolLinks.map") >= 2
    assert 'getElementById("bottomNav")' in nav
    assert 'state.uiConfig.upsnap_public_url' in tools
    assert "cloud.panel_url" in tools


def test_notice_panel_dismissal_and_mobile_contract() -> None:
    events = HTML.split("         Events\n", 1)[1]
    assert 'closest("#noticeBtn")' in events
    assert 'closest("[data-notice-mute]")' in events
    assert 'closest("[data-notice-restore]")' in events
    assert 'closest("[data-notice-view-muted]")' in events
    assert 'closest("#noticePanel")' in events
    assert 'evt.key === "Escape"' in events
    assert "closeNoticePanel" in events
    assert "data-notice-mute-all" in events
    assert "data-notice-restore-all" in events
    assert "max-width: min(" in HTML
    assert "100vw" in HTML
    assert ".app-shell.is-rail-collapsed .rail-tool-status" in HTML


def test_fmt_notice_time_handles_unix_seconds() -> None:
    fn = _function("fmtNoticeTime")
    assert "value < 1e12" in fn
    assert "value * 1000" in fn
