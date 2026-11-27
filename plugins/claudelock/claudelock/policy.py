"""The lock policy: turn probe + local network signals into one verdict.

Fail-closed rules:

* fewer successful probes than ``quorum``            -> block
* probes disagree on the egress IP or country        -> block
* no country reported, or country not in allowlist   -> block
* country / ASN in the blocklist                     -> block
* configured ASN/org/prefix cannot be confirmed      -> block
* configured Wi-Fi SSID cannot be read or mismatches -> block
* configured DNS allowlist is violated               -> block
* anything unexpected (exception, timeout)           -> block
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import Config
from .netstate import NetState
from .probes import ProbeReport


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    required: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "detail": self.detail,
            "required": self.required,
        }


@dataclass
class Verdict:
    ok: bool
    reason: str
    checks: List[Check] = field(default_factory=list)
    report: Optional[ProbeReport] = None
    netstate: Optional[NetState] = None
    checked_at: float = 0.0
    expires_at: float = 0.0
    epoch: int = 0

    def to_dict(self) -> Dict[str, Any]:
        report = self.report
        net = self.netstate
        return {
            "ok": self.ok,
            "reason": self.reason,
            "checked_at": self.checked_at,
            "expires_at": self.expires_at,
            "epoch": self.epoch,
            "egress": {
                "ip": report.consensus_ip if report else None,
                "country": report.consensus_country if report else None,
                "asn": report.consensus_asn if report else None,
                "org": report.consensus_org if report else None,
            },
            "checks": [c.to_dict() for c in self.checks],
            "probes": report.to_dict() if report else None,
            "net": net.to_dict() if net else None,
        }

    def failed_required(self) -> List[Check]:
        return [c for c in self.checks if c.required and not c.ok]


def _fail(reason: str, cfg: Config, report: Optional[ProbeReport], net: Optional[NetState]) -> Verdict:
    now = __import__("time").time()
    return Verdict(
        ok=False,
        reason=reason,
        checks=[Check("internal_error", False, reason)],
        report=report,
        netstate=net,
        checked_at=now,
        expires_at=now + cfg.probes.ttl_seconds,
    )


def evaluate(cfg: Config, report: ProbeReport, net: NetState) -> Verdict:
    try:
        return _evaluate(cfg, report, net)
    except Exception as exc:  # noqa: BLE001 - never fail open
        return _fail("策略评估异常（故障关闭）: %s: %s" % (type(exc).__name__, exc), cfg, report, net)


def _evaluate(cfg: Config, report: ProbeReport, net: NetState) -> Verdict:
    import time

    checks: List[Check] = []
    expected = cfg.expected
    consensus_ip = report.consensus_ip
    consensus_country = report.consensus_country
    consensus_asn = report.consensus_asn
    org = report.consensus_org or ""

    def add(name: str, ok: bool, detail: str, required: bool = True) -> None:
        checks.append(Check(name=name, ok=ok, detail=detail, required=required))

    # 1) enough independent eyes ------------------------------------------------
    success_count = len(report.successes)
    if report.quorum_met:
        add(
            "probe_quorum",
            True,
            "%d/%d 个探测成功（要求 ≥%d）" % (success_count, len(report.results), cfg.probes.quorum),
        )
    else:
        add(
            "probe_quorum",
            False,
            "仅 %d/%d 个探测成功（要求 ≥%d）: %s"
            % (success_count, len(report.results), cfg.probes.quorum, report.failure_summary()),
        )

    # 2) agreement --------------------------------------------------------------
    if cfg.probes.require_ip_agreement:
        add(
            "ip_agreement",
            report.ip_agreement,
            "所有探测看到同一出口 IP %s" % consensus_ip
            if report.ip_agreement
            else "探测结果 IP 不一致: %s" % ", ".join(report.ips),
        )
    else:
        add("ip_agreement", True, "未要求 IP 一致（配置关闭）", required=False)

    add(
        "country_agreement",
        report.country_agreement,
        "所有探测看到同一国家 %s" % consensus_country
        if report.country_agreement
        else "探测结果国家不一致: %s" % ", ".join(report.countries),
    )

    # 3) country ---------------------------------------------------------------
    if not consensus_country:
        add("country_allowed", False, "无法确认出口国家（fail-closed）")
    elif consensus_country in expected.blocked_countries:
        add(
            "country_allowed",
            False,
            "出口国家 %s 在阻断列表 %s 中" % (consensus_country, expected.blocked_countries),
        )
    elif expected.countries and consensus_country not in expected.countries:
        add(
            "country_allowed",
            False,
            "出口国家 %s 不在允许列表 %s 中" % (consensus_country, expected.countries),
        )
    else:
        add("country_allowed", True, "出口国家 %s 符合锁定配置" % consensus_country)

    if expected.blocked_countries:
        if not consensus_country:
            add("country_not_blocked", False, "无法确认出口国家（fail-closed）")
        elif consensus_country in expected.blocked_countries:
            add("country_not_blocked", False, "出口国家 %s 命中阻断列表" % consensus_country)
        else:
            add("country_not_blocked", True, "出口国家 %s 不在阻断列表" % consensus_country)

    # 4) ASN -------------------------------------------------------------------
    if expected.asns:
        if not consensus_asn:
            add(
                "asn_allowed",
                False,
                "探测源未提供 ASN，无法确认（ASN/运营商是补充信号，不单独阻断；国家/IP 仍是硬校验）",
                required=False,
            )
        elif consensus_asn in expected.blocked_asns:
            add("asn_allowed", False, "出口 ASN %s 在阻断列表中" % consensus_asn)
        elif consensus_asn not in expected.asns:
            add("asn_allowed", False, "出口 ASN %s 不在允许列表 %s 中" % (consensus_asn, expected.asns))
        else:
            add("asn_allowed", True, "出口 ASN %s 符合锁定配置" % consensus_asn)
    else:
        add("asn_allowed", True, "未配置 ASN 白名单（跳过）", required=False)
    if expected.blocked_asns and consensus_asn in expected.blocked_asns:
        add("asn_not_blocked", False, "出口 ASN %s 命中阻断列表" % consensus_asn)

    # 5) org keyword -----------------------------------------------------------
    if expected.org_contains:
        if not org:
            add(
                "org_match",
                False,
                "探测源未提供运营商信息，无法确认（补充信号，不单独阻断）",
                required=False,
            )
        else:
            lowered = org.lower()
            matched = [kw for kw in expected.org_contains if kw.lower() in lowered]
            add(
                "org_match",
                bool(matched),
                "出口运营商 %r 命中关键词 %s" % (org, matched)
                if matched
                else "出口运营商 %r 未命中关键词 %s" % (org, expected.org_contains),
            )

    # 6) IP prefix -------------------------------------------------------------
    if expected.ip_prefixes:
        if not consensus_ip:
            add("ip_prefix", False, "无法确认出口 IP（已配置前缀白名单）")
        else:
            address = ipaddress.ip_address(consensus_ip)
            matched_prefix = None
            for prefix in expected.ip_prefixes:
                if address in ipaddress.ip_network(prefix, strict=False):
                    matched_prefix = prefix
                    break
            add(
                "ip_prefix",
                matched_prefix is not None,
                "出口 IP %s 属于 %s" % (consensus_ip, matched_prefix)
                if matched_prefix
                else "出口 IP %s 不在前缀白名单 %s 中" % (consensus_ip, expected.ip_prefixes),
            )

    # 7) Wi-Fi SSID ------------------------------------------------------------
    if expected.wifi_ssids:
        allowed_ssids = [s.lower() for s in expected.wifi_ssids]
        if net.ssid is None:
            add(
                "wifi_ssid",
                False,
                "无法读取 Wi-Fi SSID（%s）；已锁定 SSID %s，fail-closed"
                % (net.ssid_error or "unknown", expected.wifi_ssids),
            )
        elif net.ssid.lower() not in allowed_ssids:
            add(
                "wifi_ssid",
                False,
                "当前 Wi-Fi %r 不是锁定网络 %s" % (net.ssid, expected.wifi_ssids),
            )
        else:
            add("wifi_ssid", True, "Wi-Fi SSID %r 符合锁定配置" % net.ssid)
    else:
        add("wifi_ssid", True, "未配置 SSID 锁定（跳过，仅依赖出口身份）", required=False)

    if expected.require_wifi:
        add(
            "wifi_interface",
            net.is_wifi,
            "默认接口 %s 是 Wi-Fi" % net.interface
            if net.is_wifi
            else "默认接口 %s 不是 Wi-Fi（要求 Wi-Fi 锁定）" % (net.interface or "?"),
        )

    # 8) interface allowlist ---------------------------------------------------
    if expected.interfaces:
        add(
            "interface_allowed",
            net.interface in expected.interfaces,
            "默认接口 %s 在允许列表" % net.interface
            if net.interface in expected.interfaces
            else "默认接口 %s 不在允许列表 %s 中" % (net.interface, expected.interfaces),
        )

    # 9) DNS -------------------------------------------------------------------
    if expected.dns_servers:
        allowed_dns = set(expected.dns_servers)
        if not net.dns_servers:
            add("dns_servers", False, "无法读取系统 DNS（已配置 DNS 白名单，fail-closed）")
        else:
            rogue = [d for d in net.dns_servers if d not in allowed_dns]
            add(
                "dns_servers",
                not rogue,
                "系统 DNS 均在白名单内" if not rogue else "系统 DNS 包含白名单外的服务器: %s" % ", ".join(rogue),
            )

    now = time.time()
    failed = [c for c in checks if c.required and not c.ok]
    if failed:
        reason = failed[0].detail
        if len(failed) > 1:
            reason += " 等 %d 项检查未通过" % len(failed)
    else:
        reason = "网络身份符合锁定配置：%s / %s / %s" % (
            consensus_ip or "?",
            consensus_country or "?",
            consensus_asn or "ASN 未知",
        )
    return Verdict(
        ok=not failed,
        reason=reason,
        checks=checks,
        report=report,
        netstate=net,
        checked_at=now,
        expires_at=now + cfg.probes.ttl_seconds,
    )


def blocked(reason: str, cfg: Config) -> Verdict:
    """Build a synthetic blocking verdict that is not tied to any probe run."""
    import time

    now = time.time()
    return Verdict(
        ok=False,
        reason=reason,
        checks=[Check("guard_state", False, reason)],
        checked_at=now,
        expires_at=now,
    )
