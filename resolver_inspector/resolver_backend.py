#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import shutil
import socket
import stat
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any


class ResolverError(RuntimeError):
    def __init__(self, message: str, *, name: str = "", code: int | None = None):
        super().__init__(message)
        self.name = str(name or "")
        self.code = code

    @property
    def vanished(self) -> bool:
        return self.name in {
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.UnknownObject",
        }

    @property
    def permission_denied(self) -> bool:
        return self.name in {
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.AuthFailed",
        }


class _SdBusError(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("message", ctypes.c_char_p),
        ("_need_free", ctypes.c_int),
    ]


def _decode_cstr(value) -> str:
    if not value:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class SdBusClient:
    """Small synchronous sd-bus reader used only for resolver inspection."""

    def __init__(self, timeout_usec: int = 5_000_000):
        library = ctypes.util.find_library("systemd") or "libsystemd.so.0"
        try:
            self.lib = ctypes.CDLL(library)
        except OSError as exc:
            raise ResolverError(f"libsystemd is unavailable: {exc}") from exc
        self._configure()
        self.bus = ctypes.c_void_p()
        rc = self.lib.sd_bus_open_system(ctypes.byref(self.bus))
        if rc < 0:
            raise ResolverError(self._errno_text(rc), code=rc)
        if hasattr(self.lib, "sd_bus_set_method_call_timeout"):
            try:
                self.lib.sd_bus_set_method_call_timeout(self.bus, ctypes.c_uint64(int(timeout_usec)))
            except Exception:
                pass

    def _configure(self):
        L = self.lib
        L.sd_bus_open_system.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        L.sd_bus_open_system.restype = ctypes.c_int
        L.sd_bus_unref.argtypes = [ctypes.c_void_p]
        L.sd_bus_unref.restype = ctypes.c_void_p
        L.sd_bus_message_unref.argtypes = [ctypes.c_void_p]
        L.sd_bus_message_unref.restype = ctypes.c_void_p
        L.sd_bus_error_free.argtypes = [ctypes.POINTER(_SdBusError)]
        L.sd_bus_error_free.restype = None
        L.sd_bus_message_peek_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char), ctypes.POINTER(ctypes.c_char_p)]
        L.sd_bus_message_peek_type.restype = ctypes.c_int
        L.sd_bus_message_enter_container.argtypes = [ctypes.c_void_p, ctypes.c_char, ctypes.c_char_p]
        L.sd_bus_message_enter_container.restype = ctypes.c_int
        L.sd_bus_message_exit_container.argtypes = [ctypes.c_void_p]
        L.sd_bus_message_exit_container.restype = ctypes.c_int
        L.sd_bus_message_read_basic.argtypes = [ctypes.c_void_p, ctypes.c_char, ctypes.c_void_p]
        L.sd_bus_message_read_basic.restype = ctypes.c_int
        L.sd_bus_call_method.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.POINTER(_SdBusError), ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_char_p,
        ]
        L.sd_bus_call_method.restype = ctypes.c_int
        if hasattr(L, "sd_bus_set_method_call_timeout"):
            L.sd_bus_set_method_call_timeout.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
            L.sd_bus_set_method_call_timeout.restype = ctypes.c_int

    @staticmethod
    def _errno_text(rc: int) -> str:
        try:
            return os.strerror(abs(int(rc)))
        except Exception:
            return f"D-Bus error {rc}"

    def close(self):
        if getattr(self, "bus", None):
            self.lib.sd_bus_unref(self.bus)
            self.bus = ctypes.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _call(self, destination: str, path: str, interface: str, member: str,
              signature: str | None = None, args: tuple[str, ...] = ()) -> Any:
        error = _SdBusError()
        reply = ctypes.c_void_p()
        fixed = (
            self.bus,
            destination.encode("utf-8"), path.encode("utf-8"), interface.encode("utf-8"), member.encode("utf-8"),
            ctypes.byref(error), ctypes.byref(reply),
        )
        if signature is None:
            rc = self.lib.sd_bus_call_method(*fixed, None)
        else:
            # Resolver Inspector only needs string arguments for GetNameOwner and Properties.Get.
            # Keep this reader deliberately narrow rather than implementing arbitrary calls.
            cargs = tuple(ctypes.c_char_p(str(arg).encode("utf-8")) for arg in args)
            rc = self.lib.sd_bus_call_method(*fixed, signature.encode("ascii"), *cargs)
        if rc < 0:
            name = _decode_cstr(error.name)
            message = _decode_cstr(error.message) or self._errno_text(rc)
            self.lib.sd_bus_error_free(ctypes.byref(error))
            if reply:
                self.lib.sd_bus_message_unref(reply)
            raise ResolverError(message, name=name, code=rc)
        self.lib.sd_bus_error_free(ctypes.byref(error))
        try:
            return self._decode_message(reply)
        finally:
            self.lib.sd_bus_message_unref(reply)

    def _decode_message(self, message: ctypes.c_void_p) -> Any:
        values = []
        while True:
            present = self.lib.sd_bus_message_peek_type(message, None, None)
            if present < 0:
                raise ResolverError(self._errno_text(present), code=present)
            if present == 0:
                break
            values.append(self._decode_one(message))
        return values[0] if len(values) == 1 else values

    def _peek(self, message):
        type_c = ctypes.c_char()
        contents = ctypes.c_char_p()
        rc = self.lib.sd_bus_message_peek_type(message, ctypes.byref(type_c), ctypes.byref(contents))
        if rc < 0:
            raise ResolverError(self._errno_text(rc), code=rc)
        if rc == 0:
            return None, None
        return type_c.value.decode("ascii"), _decode_cstr(contents.value)

    def _read_basic(self, message, kind, out_ptr):
        rc = self.lib.sd_bus_message_read_basic(message, kind.encode("ascii"), out_ptr)
        if rc < 0:
            raise ResolverError(self._errno_text(rc), code=rc)
        if rc == 0:
            raise ResolverError(f"Missing D-Bus value of type {kind}")

    def _decode_one(self, message):
        kind, contents = self._peek(message)
        if kind is None:
            raise ResolverError("Unexpected end of D-Bus message")
        if kind in {"a", "r", "e", "v", "(", "{"}:
            rc = self.lib.sd_bus_message_enter_container(
                message, kind.encode("ascii"), contents.encode("ascii") if contents else None
            )
            if rc < 0:
                raise ResolverError(self._errno_text(rc), code=rc)
            children = []
            while True:
                present = self.lib.sd_bus_message_peek_type(message, None, None)
                if present < 0:
                    raise ResolverError(self._errno_text(present), code=present)
                if present == 0:
                    break
                children.append(self._decode_one(message))
            rc = self.lib.sd_bus_message_exit_container(message)
            if rc < 0:
                raise ResolverError(self._errno_text(rc), code=rc)
            if kind == "v":
                return children[0] if children else None
            if kind in {"r", "(", "e", "{"}:
                return tuple(children)
            if kind == "a":
                if children and all(isinstance(x, tuple) and len(x) == 2 for x in children) and (contents or "").startswith("{"):
                    return {str(k): v for k, v in children}
                return children
        if kind in {"s", "o", "g"}:
            value = ctypes.c_char_p(); self._read_basic(message, kind, ctypes.byref(value)); return _decode_cstr(value.value)
        if kind == "b":
            value = ctypes.c_int(); self._read_basic(message, kind, ctypes.byref(value)); return bool(value.value)
        if kind == "u":
            value = ctypes.c_uint32(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "i":
            value = ctypes.c_int32(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "t":
            value = ctypes.c_uint64(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "x":
            value = ctypes.c_int64(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "q":
            value = ctypes.c_uint16(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "n":
            value = ctypes.c_int16(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "y":
            value = ctypes.c_ubyte(); self._read_basic(message, kind, ctypes.byref(value)); return int(value.value)
        if kind == "d":
            value = ctypes.c_double(); self._read_basic(message, kind, ctypes.byref(value)); return float(value.value)
        raise ResolverError(f"Unsupported D-Bus value type {kind!r} ({contents})")

    def get_name_owner(self, name: str) -> str:
        value = self._call(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "GetNameOwner", "s", (name,)
        )
        return str(value or "")

    def get_property(self, unique_owner: str, path: str, interface: str, prop: str) -> Any:
        if not str(unique_owner).startswith(":"):
            raise ResolverError("Resolver property reads require an already-running unique bus owner.")
        return self._call(unique_owner, path, "org.freedesktop.DBus.Properties", "Get", "ss", (interface, prop))


MANAGER_PATH = "/org/freedesktop/resolve1"
MANAGER_IFACE = "org.freedesktop.resolve1.Manager"
LINK_IFACE = "org.freedesktop.resolve1.Link"
RESOLVED_NAME = "org.freedesktop.resolve1"


def now_stamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _safe_get(client: SdBusClient, owner: str, path: str, iface: str, prop: str, default=None):
    try:
        return client.get_property(owner, path, iface, prop)
    except Exception:
        return default


def _interface_name(ifindex: int) -> str:
    if not ifindex:
        return ""
    try:
        return socket.if_indextoname(int(ifindex))
    except OSError:
        return ""


def _ip_text(family: int, raw: Any) -> str:
    try:
        data = bytes(int(x) & 0xff for x in raw)
        return socket.inet_ntop(int(family), data)
    except Exception:
        return ""


def _server_record(entry: Any, *, manager: bool, extended: bool) -> dict[str, Any]:
    if not isinstance(entry, (tuple, list)):
        return {}
    try:
        if manager:
            if extended and len(entry) >= 5:
                ifindex, family, raw, port, server_name = entry[:5]
            elif len(entry) >= 3:
                ifindex, family, raw = entry[:3]; port, server_name = 53, ""
            else:
                return {}
        else:
            if extended and len(entry) >= 4:
                family, raw, port, server_name = entry[:4]
            elif len(entry) >= 2:
                family, raw = entry[:2]; port, server_name = 53, ""
            else:
                return {}
            ifindex = 0
        address = _ip_text(int(family), raw)
        return {
            "ifindex": int(ifindex),
            "interface": _interface_name(int(ifindex)),
            "family": int(family),
            "address": address,
            "port": int(port),
            "server_name": str(server_name or ""),
        }
    except Exception:
        return {}


def format_server(rec: dict[str, Any], *, include_scope: bool = False) -> str:
    address = str(rec.get("address") or "")
    if not address:
        return ""
    if rec.get("family") == socket.AF_INET6 and rec.get("interface") and address.lower().startswith("fe80:"):
        address = f"{address}%{rec['interface']}"
    port = int(rec.get("port") or 53)
    text = address if port == 53 else (f"[{address}]:{port}" if ":" in address else f"{address}:{port}")
    if rec.get("server_name"):
        text += f"#{rec['server_name']}"
    if include_scope and rec.get("ifindex"):
        text += f" ({rec.get('interface') or 'ifindex ' + str(rec.get('ifindex'))})"
    return text


def _parse_manager_servers(value: Any, *, extended: bool) -> list[dict[str, Any]]:
    out = []
    for entry in value or []:
        rec = _server_record(entry, manager=True, extended=extended)
        if rec:
            out.append(rec)
    return out


def _parse_link_servers(value: Any, ifindex: int, ifname: str, *, extended: bool) -> list[dict[str, Any]]:
    out = []
    for entry in value or []:
        rec = _server_record(entry, manager=False, extended=extended)
        if rec:
            rec["ifindex"] = int(ifindex); rec["interface"] = str(ifname)
            out.append(rec)
    return out


def _parse_domains(value: Any, *, manager: bool, ifindex: int = 0, ifname: str = "") -> list[dict[str, Any]]:
    out = []
    for entry in value or []:
        try:
            if manager:
                idx, name, route_only = entry[:3]
                idx = int(idx); name = str(name); route_only = bool(route_only)
                name_if = _interface_name(idx)
            else:
                name, route_only = entry[:2]
                idx = int(ifindex); name = str(name); route_only = bool(route_only); name_if = ifname
            out.append({
                "ifindex": idx,
                "interface": name_if,
                "domain": name,
                "route_only": route_only,
                "kind": "Route-only" if route_only else "Search",
            })
        except Exception:
            continue
    return out


def parse_resolv_conf(path: Path = Path("/etc/resolv.conf")) -> dict[str, Any]:
    result = {"path": str(path), "exists": path.exists(), "target": "", "nameservers": [], "search": [], "domain": "", "options": [], "sortlist": [], "raw": []}
    try:
        if path.is_symlink():
            result["target"] = os.path.realpath(path)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return result
    for raw in lines:
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        result["raw"].append(line)
        parts = line.split()
        if not parts:
            continue
        key, values = parts[0].lower(), parts[1:]
        if key == "nameserver" and values:
            result["nameservers"].append(values[0])
        elif key == "search":
            result["search"] = values
        elif key == "domain" and values:
            result["domain"] = values[0]
        elif key == "options":
            result["options"].extend(values)
        elif key == "sortlist":
            result["sortlist"].extend(values)
    if not result["search"] and result["domain"]:
        result["search"] = [result["domain"]]
    return result


def parse_nsswitch_hosts(path: Path = Path("/etc/nsswitch.conf")) -> dict[str, Any]:
    result = {"path": str(path), "exists": path.exists(), "hosts": "", "tokens": []}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return result
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip() == "hosts":
            result["hosts"] = value.strip()
            result["tokens"] = value.strip().split()
            break
    return result


def _resolv_conf_kind(info: dict[str, Any]) -> str:
    target = str(info.get("target") or "")
    if target.endswith("/run/systemd/resolve/stub-resolv.conf"):
        return "systemd-resolved stub"
    if target.endswith("/run/systemd/resolve/resolv.conf"):
        return "systemd-resolved uplink"
    if not info.get("exists"):
        return "Missing"
    if target:
        return f"Symlink → {target}"
    return "Regular/externally managed file"


def collect_resolved_snapshot() -> dict[str, Any]:
    """Collect resolver manager and link state without starting systemd-resolved."""
    snapshot = {
        "backend": "traditional",
        "resolved_active": False,
        "owner": "",
        "manager": {},
        "links": [],
        "domains": [],
        "resolv_conf": parse_resolv_conf(),
        "nsswitch": parse_nsswitch_hosts(),
        "acquired": now_stamp(),
        "dbus_error": "",
    }
    snapshot["resolv_conf"]["kind"] = _resolv_conf_kind(snapshot["resolv_conf"])
    try:
        client = SdBusClient()
    except Exception as exc:
        snapshot["dbus_error"] = str(exc)
        return snapshot
    try:
        try:
            owner = client.get_name_owner(RESOLVED_NAME)
        except ResolverError as exc:
            # GetNameOwner does not activate a service. Absence means fallback mode.
            snapshot["dbus_error"] = str(exc)
            return snapshot
        if not owner.startswith(":"):
            return snapshot
        snapshot["backend"] = "systemd-resolved"
        snapshot["resolved_active"] = True
        snapshot["owner"] = owner

        def mgr(prop, default=None):
            return _safe_get(client, owner, MANAGER_PATH, MANAGER_IFACE, prop, default)

        dns_ex = mgr("DNSEx", None)
        dns = _parse_manager_servers(dns_ex, extended=True) if dns_ex is not None else _parse_manager_servers(mgr("DNS", []), extended=False)
        fallback_ex = mgr("FallbackDNSEx", None)
        fallback = _parse_manager_servers(fallback_ex, extended=True) if fallback_ex is not None else _parse_manager_servers(mgr("FallbackDNS", []), extended=False)
        cur_ex = mgr("CurrentDNSServerEx", None)
        if cur_ex is not None:
            current = _server_record(cur_ex, manager=True, extended=True)
        else:
            current = _server_record(mgr("CurrentDNSServer", ()), manager=True, extended=False)
        domains = _parse_domains(mgr("Domains", []), manager=True)
        snapshot["domains"] = domains
        snapshot["manager"] = {
            "llmnr_hostname": mgr("LLMNRHostname", ""),
            "llmnr": mgr("LLMNR", ""),
            "mdns": mgr("MulticastDNS", ""),
            "dot": mgr("DNSOverTLS", ""),
            "dns": dns,
            "fallback_dns": fallback,
            "current_dns": current,
            "domains": domains,
            "transaction_statistics": mgr("TransactionStatistics", ()),
            "cache_statistics": mgr("CacheStatistics", ()),
            "dnssec": mgr("DNSSEC", ""),
            "dnssec_statistics": mgr("DNSSECStatistics", ()),
            "dnssec_supported": mgr("DNSSECSupported", None),
            "nta": mgr("DNSSECNegativeTrustAnchors", []),
            "stub_listener": mgr("DNSStubListener", ""),
            "resolv_conf_mode": mgr("ResolvConfMode", ""),
        }

        links = []
        for ifindex, ifname in socket.if_nameindex():
            path = f"/org/freedesktop/resolve1/link/_{int(ifindex)}"
            # ScopesMask is a cheap existence/provenance probe. If the Link object is
            # absent for this interface, skip it without disturbing other links.
            scopes = _safe_get(client, owner, path, LINK_IFACE, "ScopesMask", None)
            if scopes is None:
                continue
            dns_ex_l = _safe_get(client, owner, path, LINK_IFACE, "DNSEx", None)
            dns_l = _parse_link_servers(dns_ex_l, ifindex, ifname, extended=True) if dns_ex_l is not None else _parse_link_servers(_safe_get(client, owner, path, LINK_IFACE, "DNS", []), ifindex, ifname, extended=False)
            cur_ex_l = _safe_get(client, owner, path, LINK_IFACE, "CurrentDNSServerEx", None)
            if cur_ex_l is not None:
                current_l = _server_record(cur_ex_l, manager=False, extended=True)
            else:
                current_l = _server_record(_safe_get(client, owner, path, LINK_IFACE, "CurrentDNSServer", ()), manager=False, extended=False)
            if current_l:
                current_l["ifindex"] = int(ifindex); current_l["interface"] = ifname
            link_domains = _parse_domains(_safe_get(client, owner, path, LINK_IFACE, "Domains", []), manager=False, ifindex=ifindex, ifname=ifname)
            links.append({
                "ifindex": int(ifindex), "interface": ifname, "path": path,
                "scopes_mask": int(scopes or 0),
                "dns": dns_l,
                "current_dns": current_l,
                "domains": link_domains,
                "default_route": _safe_get(client, owner, path, LINK_IFACE, "DefaultRoute", None),
                "llmnr": _safe_get(client, owner, path, LINK_IFACE, "LLMNR", ""),
                "mdns": _safe_get(client, owner, path, LINK_IFACE, "MulticastDNS", ""),
                "dot": _safe_get(client, owner, path, LINK_IFACE, "DNSOverTLS", ""),
                "dnssec": _safe_get(client, owner, path, LINK_IFACE, "DNSSEC", ""),
                "dnssec_supported": _safe_get(client, owner, path, LINK_IFACE, "DNSSECSupported", None),
                "nta": _safe_get(client, owner, path, LINK_IFACE, "DNSSECNegativeTrustAnchors", []),
            })
        snapshot["links"] = links
        return snapshot
    finally:
        client.close()


RR_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 39: "DNAME", 43: "DS", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 50: "NSEC3", 52: "TLSA", 64: "SVCB", 65: "HTTPS",
}


def _rr_data(rr: Any) -> str:
    if not isinstance(rr, dict):
        return str(rr)
    ignored = {"key", "raw"}
    pieces = []
    for key, value in rr.items():
        if key in ignored:
            continue
        if isinstance(value, list):
            pieces.append(f"{key}=" + ", ".join(str(x) for x in value))
        elif isinstance(value, dict):
            pieces.append(f"{key}=" + json.dumps(value, ensure_ascii=False, sort_keys=True))
        else:
            pieces.append(f"{key}={value}")
    if pieces:
        return "; ".join(pieces)
    raw = rr.get("raw")
    return f"raw={raw}" if raw else ""


def _parse_cache_json(data: Any) -> list[dict[str, Any]]:
    # systemd 254+ JSON is an array of scopes. Each scope contains a cache array;
    # each cache entry has a key and one or more resource records in rrs[].
    if isinstance(data, dict) and "dump" in data:
        data = data.get("dump")
    scopes = data if isinstance(data, list) else []
    out = []
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        protocol = str(scope.get("protocol") or "")
        ifindex = int(scope.get("ifindex") or 0)
        ifname = str(scope.get("ifname") or "")
        dnssec = str(scope.get("dnssec") or "")
        dot = str(scope.get("dnsOverTLS") or "")
        for entry in scope.get("cache") or []:
            if not isinstance(entry, dict):
                continue
            key = entry.get("key") or {}
            name = str(key.get("name") or "") if isinstance(key, dict) else ""
            rrtype_num = key.get("type") if isinstance(key, dict) else None
            rrtype = RR_TYPES.get(rrtype_num, str(rrtype_num or ""))
            until = entry.get("until", "")
            rrs = entry.get("rrs") or []
            if not rrs:
                out.append({"name": name, "type": rrtype, "data": "", "scope": ifname or "Global", "protocol": protocol, "dnssec": dnssec, "dot": dot, "until": until})
            for item in rrs:
                rr = item.get("rr") if isinstance(item, dict) else item
                if isinstance(rr, dict):
                    rrkey = rr.get("key") or {}
                    rrname = str(rrkey.get("name") or name) if isinstance(rrkey, dict) else name
                    typenum = rrkey.get("type", rrtype_num) if isinstance(rrkey, dict) else rrtype_num
                    typetext = RR_TYPES.get(typenum, str(typenum or rrtype))
                else:
                    rrname = name; typetext = rrtype
                out.append({
                    "name": rrname,
                    "type": typetext,
                    "data": _rr_data(rr),
                    "scope": ifname or (f"ifindex {ifindex}" if ifindex else "Global"),
                    "protocol": protocol,
                    "dnssec": dnssec,
                    "dot": dot,
                    "until": until,
                })
    return out


def _parse_cache_text(text: str) -> list[dict[str, Any]]:
    out = []
    scope = {"protocol": "", "ifindex": 0, "ifname": ""}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line == "No entries.":
            continue
        if line.startswith("Scope "):
            scope = {"protocol": "", "ifindex": 0, "ifname": ""}
            for token in line[len("Scope "):].split():
                if "=" not in token:
                    continue
                key, value = token.split("=", 1)
                if key == "ifindex":
                    try: scope[key] = int(value)
                    except ValueError: scope[key] = 0
                else:
                    scope[key] = value
            continue
        parts = line.split(None, 3)
        if len(parts) >= 4 and parts[1].upper() in {"IN", "CH", "HS"}:
            out.append({
                "name": parts[0], "type": parts[2], "data": parts[3],
                "scope": scope.get("ifname") or (f"ifindex {scope.get('ifindex')}" if scope.get("ifindex") else "Global"),
                "protocol": scope.get("protocol", ""), "dnssec": "", "dot": "", "until": "",
            })
    return out


def cache_command_preflight(resolved_active: bool) -> tuple[str | None, str]:
    """Validate existing monitor access without activating systemd-resolved."""
    if not resolved_active:
        return None, "Cache inventory requires an already-running systemd-resolved backend."
    monitor_socket = Path("/run/systemd/resolve/io.systemd.Resolve.Monitor")
    try:
        socket_ready = monitor_socket.exists() and stat.S_ISSOCK(monitor_socket.stat().st_mode)
    except OSError:
        socket_ready = False
    if not socket_ready:
        return None, ("The resolved read-only monitor socket is not present; detailed cache "
                      "inventory is unavailable without risking service activation.")
    exe = shutil.which("resolvectl")
    if not exe:
        return None, "resolvectl is not installed; detailed cache inventory is unavailable."
    return exe, ""


def parse_cache_json_output(output: str) -> list[dict[str, Any]]:
    return _parse_cache_json(json.loads(output))


def parse_cache_text_output(output: str) -> list[dict[str, Any]]:
    return _parse_cache_text(output)


def collect_cache_records(resolved_active: bool) -> tuple[list[dict[str, Any]], str]:
    """Non-interactive compatibility reader; the GUI uses cancellable QProcess."""
    exe, reason = cache_command_preflight(resolved_active)
    if not exe:
        return [], reason
    try:
        cp = subprocess.run([exe, "--no-ask-password", "--json=short", "show-cache"],
                            text=True, capture_output=True, timeout=12, check=False)
    except Exception as exc:
        return [], f"Cache inventory failed: {exc}"
    if cp.returncode == 0:
        try:
            return parse_cache_json_output(cp.stdout), ""
        except (ValueError, TypeError):
            pass
    else:
        msg = (cp.stderr or "resolvectl show-cache failed").lower()
        if not ("json" in msg and any(x in msg for x in (
            "unknown option", "unrecognized option", "unrecognised option",
            "invalid option", "unsupported option", "unknown argument",
        ))):
            return [], (cp.stderr or "resolvectl show-cache failed").strip()
    try:
        cp2 = subprocess.run([exe, "--no-ask-password", "--no-pager", "show-cache"],
                             text=True, capture_output=True, timeout=12, check=False)
    except Exception as exc:
        return [], f"Cache inventory failed: {exc}"
    if cp2.returncode != 0:
        return [], (cp2.stderr or "resolvectl show-cache failed").strip()
    return parse_cache_text_output(cp2.stdout), ""


def global_records(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    if snapshot.get("resolved_active"):
        m = snapshot.get("manager") or {}
        system_dns = [r for r in m.get("dns", []) if not r.get("ifindex")]
        all_dns = m.get("dns", [])
        search = [d["domain"] for d in m.get("domains", []) if not d.get("ifindex") and not d.get("route_only")]
        routes = [d["domain"] for d in m.get("domains", []) if not d.get("ifindex") and d.get("route_only")]
        protocols = ", ".join(x for x in [f"LLMNR {m.get('llmnr')}" if m.get('llmnr') else "", f"mDNS {m.get('mdns')}" if m.get('mdns') else "", f"DoT {m.get('dot')}" if m.get('dot') else ""] if x)
        dnssec = str(m.get("dnssec") or "")
        if m.get("dnssec_supported") is not None:
            dnssec += f" ({'supported' if m.get('dnssec_supported') else 'not currently supported'})"
        return [{
            "scope": "Global",
            "backend": "systemd-resolved",
            "dns_servers": ", ".join(format_server(r) for r in system_dns) or "—",
            "all_dns_servers": ", ".join(format_server(r, include_scope=True) for r in all_dns) or "—",
            "current_dns": format_server(m.get("current_dns") or {}, include_scope=True) or "—",
            "search_domains": ", ".join(search) or "—",
            "route_domains": ", ".join(routes) or "—",
            "protocols": protocols or "—",
            "dnssec": dnssec or "—",
            "resolv_conf_mode": m.get("resolv_conf_mode") or "—",
            "manager": m,
        }]
    rc = snapshot.get("resolv_conf") or {}
    return [{
        "scope": "Global",
        "backend": "Traditional resolv.conf / NSS",
        "dns_servers": ", ".join(rc.get("nameservers") or []) or "—",
        "all_dns_servers": ", ".join(rc.get("nameservers") or []) or "—",
        "current_dns": "Not exposed by this backend",
        "search_domains": ", ".join(rc.get("search") or []) or "—",
        "route_domains": "Not exposed by this backend",
        "protocols": "NSS/libc resolver context",
        "dnssec": "Not exposed by this backend",
        "resolv_conf_mode": rc.get("kind") or "—",
        "manager": {},
    }]


def link_records(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for link in snapshot.get("links") or []:
        protocols = ", ".join(x for x in [f"LLMNR {link.get('llmnr')}" if link.get('llmnr') else "", f"mDNS {link.get('mdns')}" if link.get('mdns') else "", f"DoT {link.get('dot')}" if link.get('dot') else ""] if x)
        domains = [d.get("domain", "") for d in link.get("domains") or []]
        out.append({
            "ifindex": link.get("ifindex"), "interface": link.get("interface"),
            "dns_servers": ", ".join(format_server(r) for r in link.get("dns") or []) or "—",
            "current_dns": format_server(link.get("current_dns") or {}) or "—",
            "domains": ", ".join(domains) or "—",
            "default_route": "Yes" if link.get("default_route") is True else "No" if link.get("default_route") is False else "Unknown",
            "protocols": protocols or "—",
            "dnssec": (str(link.get("dnssec") or "—") + (" · supported" if link.get("dnssec_supported") is True else " · unsupported/unknown" if link.get("dnssec_supported") is False else "")),
            "link": link,
        })
    return out


def domain_records(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    links_by_index = {int(l.get("ifindex")): l for l in snapshot.get("links") or [] if l.get("ifindex") is not None}
    out = []
    if snapshot.get("resolved_active"):
        for d in snapshot.get("domains") or []:
            idx = int(d.get("ifindex") or 0)
            link = links_by_index.get(idx, {})
            current = (snapshot.get("manager") or {}).get("current_dns") if idx == 0 else link.get("current_dns")
            out.append({
                "domain": ("~" + d.get("domain", "")) if d.get("route_only") and d.get("domain") not in {"", "."} else ("~." if d.get("route_only") and d.get("domain") in {"", "."} else d.get("domain", "")),
                "kind": d.get("kind"),
                "scope": "Global" if idx == 0 else "Link",
                "interface": d.get("interface") or "—",
                "default_route": "—" if idx == 0 else ("Yes" if link.get("default_route") is True else "No" if link.get("default_route") is False else "Unknown"),
                "dns_server": format_server(current or {}) or "—",
                "domain_raw": d.get("domain", ""),
                "route_only": bool(d.get("route_only")),
                "ifindex": idx,
            })
    else:
        for name in (snapshot.get("resolv_conf") or {}).get("search") or []:
            out.append({"domain": name, "kind": "Search", "scope": "Global", "interface": "—", "default_route": "—", "dns_server": ", ".join((snapshot.get("resolv_conf") or {}).get("nameservers") or []) or "—", "domain_raw": name, "route_only": False, "ifindex": 0})
    return out


def statistics_records(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    if not snapshot.get("resolved_active"):
        return []
    m = snapshot.get("manager") or {}
    out = []
    tx = list(m.get("transaction_statistics") or [])
    if len(tx) >= 1: out.append({"group": "Transactions", "metric": "Current Transactions", "value": tx[0], "meaning": "Currently ongoing resolver transactions."})
    if len(tx) >= 2: out.append({"group": "Transactions", "metric": "Total Transactions", "value": tx[1], "meaning": "Cumulative processed transactions since statistics were last reset/service start."})
    cache = list(m.get("cache_statistics") or [])
    labels = [("Current Cache Entries", "Current positive and negative cache entries."), ("Cache Hits", "Cumulative cache hits."), ("Cache Misses", "Cumulative cache misses.")]
    for i, (name, meaning) in enumerate(labels):
        if len(cache) > i: out.append({"group": "Cache", "metric": name, "value": cache[i], "meaning": meaning})
    ds = list(m.get("dnssec_statistics") or [])
    labels = [("Secure", "Successfully validated signed RRsets/non-existence proofs."), ("Insecure", "Successfully established legitimately unsigned data."), ("Bogus", "DNSSEC validation failed."), ("Indeterminate", "Validation could not be completed.")]
    for i, (name, meaning) in enumerate(labels):
        if len(ds) > i: out.append({"group": "DNSSEC", "metric": name, "value": ds[i], "meaning": meaning})
    out.append({"group": "DNSSEC", "metric": "DNSSEC Supported", "value": "Yes" if m.get("dnssec_supported") is True else "No" if m.get("dnssec_supported") is False else "Unknown", "meaning": "Whether DNSSEC is currently enabled and supported across configured resolver scopes."})
    return out
