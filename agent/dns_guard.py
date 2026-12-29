"""Bảo vệ cấu hình DNS tầng hệ điều hành cho OpenGuard Kids (D11 / F2 / M3).

Gồm 3 cơ chế phòng vệ trên Windows 10/11 (yêu cầu quyền Administrator hoặc LocalSystem):
1. Đặt DNS Dual-Stack về Loopback (IPv4 127.0.0.1 + IPv6 ::1) & tự khôi phục khi bị đổi.
2. Luật Windows Defender Firewall: chặn DoT/DoQ (TCP/UDP 853) và chặn truy vấn DNS
   trực tiếp (TCP/UDP 53) ra bên ngoài trừ địa chỉ Upstream của Agent.
3. Chính sách trình duyệt qua Windows Registry (HKLM\\SOFTWARE\\Policies): khóa tắt DoH
   trên Microsoft Edge, Google Chrome và Mozilla Firefox.
"""

import ipaddress
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

FIREWALL_RULE_NAMES = (
    "OGK-Allow-Agent-DNS-UDP",
    "OGK-Allow-Agent-DNS-TCP",
    "OGK-Block-DoT-TCP-853",
    "OGK-Block-DoT-UDP-853",
    "OGK-Block-Bypass-DNS-UDP-53",
    "OGK-Block-Bypass-DNS-TCP-53",
)

CHROMIUM_DOH_POLICIES = (
    (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off"),
)

FIREFOX_DOH_POLICY_KEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
FIREFOX_DOH_VALUES = (("Enabled", 0), ("Locked", 1))

CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _system32_binary(name: str) -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(root) / "System32" / name)


def _powershell_binary() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def run_system_command(args: list[str]) -> subprocess.CompletedProcess[str]:
    # Chỉ thực thi tệp nhị phân hệ thống trong System32 với danh sách tham số tĩnh (không shell)
    return subprocess.run(  # noqa: S603
        args,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _exclude_v4(
    blocks: list[ipaddress.IPv4Network], target: ipaddress.IPv4Network
) -> list[ipaddress.IPv4Network]:
    result: list[ipaddress.IPv4Network] = []
    for block in blocks:
        if target.subnet_of(block):
            result.extend(block.address_exclude(target))
        else:
            result.append(block)
    return result


def _exclude_v6(
    blocks: list[ipaddress.IPv6Network], target: ipaddress.IPv6Network
) -> list[ipaddress.IPv6Network]:
    result: list[ipaddress.IPv6Network] = []
    for block in blocks:
        if target.subnet_of(block):
            result.extend(block.address_exclude(target))
        else:
            result.append(block)
    return result


def compute_blocked_dns_remote_ips(upstream_ip: str = "10.0.2.3") -> list[str]:
    """Tính tập dải CIDR phủ toàn bộ IPv4 + IPv6 ngoại trừ Loopback và IP Upstream của Agent.

    Trong Windows Defender Firewall, luật Block luôn thắng luật Allow thông thường; việc loại trừ
    chính xác 127.0.0.0/8, ::1/128 và upstream_ip ngay trong trường remoteip đảm bảo Stub Resolver
    và DNS Proxy luôn hoạt động thông suốt, trong khi mọi nỗ lực đi vòng ra 8.8.8.8, 1.1.1.1 hay
    DNS IPv6 quảng bá (như fd17:...::3) đều bị chặn đứng ở tầng nhân.
    """
    v4_blocks = [ipaddress.IPv4Network("0.0.0.0/0")]
    v4_blocks = _exclude_v4(v4_blocks, ipaddress.IPv4Network("127.0.0.0/8"))

    v6_blocks = [ipaddress.IPv6Network("::/0")]
    v6_blocks = _exclude_v6(v6_blocks, ipaddress.IPv6Network("::1/128"))

    parsed_upstream = ipaddress.ip_address(upstream_ip)
    if isinstance(parsed_upstream, ipaddress.IPv4Address):
        v4_blocks = _exclude_v4(v4_blocks, ipaddress.IPv4Network(f"{parsed_upstream}/32"))
    else:
        v6_blocks = _exclude_v6(v6_blocks, ipaddress.IPv6Network(f"{parsed_upstream}/128"))

    return [str(net) for net in v4_blocks] + [str(net) for net in v6_blocks]


def build_firewall_enable_commands(
    upstream_ip: str = "10.0.2.3",
    agent_program: str | None = None,
) -> list[list[str]]:
    """Sinh danh sách lệnh netsh cài đặt tường lửa chặn cổng 53/853 đi vòng."""
    netsh = _system32_binary("netsh.exe")
    program = agent_program or sys.executable
    remote_ips = ",".join(compute_blocked_dns_remote_ips(upstream_ip))

    commands: list[list[str]] = [
        [netsh, "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
        for rule in FIREWALL_RULE_NAMES
    ]
    commands.extend(
        [
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Allow-Agent-DNS-UDP",
                "dir=out",
                "action=allow",
                f"program={program}",
                "protocol=UDP",
                "remoteport=53",
            ],
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Allow-Agent-DNS-TCP",
                "dir=out",
                "action=allow",
                f"program={program}",
                "protocol=TCP",
                "remoteport=53",
            ],
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Block-DoT-TCP-853",
                "dir=out",
                "action=block",
                "protocol=TCP",
                "remoteport=853",
            ],
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Block-DoT-UDP-853",
                "dir=out",
                "action=block",
                "protocol=UDP",
                "remoteport=853",
            ],
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Block-Bypass-DNS-UDP-53",
                "dir=out",
                "action=block",
                "protocol=UDP",
                "remoteport=53",
                f"remoteip={remote_ips}",
            ],
            [
                netsh,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=OGK-Block-Bypass-DNS-TCP-53",
                "dir=out",
                "action=block",
                "protocol=TCP",
                "remoteport=53",
                f"remoteip={remote_ips}",
            ],
        ]
    )
    return commands


def build_firewall_disable_commands() -> list[list[str]]:
    netsh = _system32_binary("netsh.exe")
    return [
        [netsh, "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
        for rule in FIREWALL_RULE_NAMES
    ]


def apply_firewall_rules(
    upstream_ip: str = "10.0.2.3",
    agent_program: str | None = None,
    runner: CommandRunner = run_system_command,
) -> bool:
    commands = build_firewall_enable_commands(upstream_ip, agent_program)
    add_results = []
    for cmd in commands:
        res = runner(cmd)
        if "add" in cmd:
            add_results.append(res.returncode == 0)
    return all(add_results)


def remove_firewall_rules(runner: CommandRunner = run_system_command) -> bool:
    for cmd in build_firewall_disable_commands():
        runner(cmd)
    return True


def apply_browser_doh_policies(reg_module: object | None = None) -> bool:
    """Ghi khóa Registry HKLM tắt DoH cho Microsoft Edge, Google Chrome và Firefox."""
    winreg_mod = reg_module
    if winreg_mod is None:
        if sys.platform != "win32":
            return False
        import winreg as winreg_mod  # type: ignore[no-redef]

    try:
        hklm = winreg_mod.HKEY_LOCAL_MACHINE  # type: ignore[attr-defined]
        for subkey, value_name, value_data in CHROMIUM_DOH_POLICIES:
            with winreg_mod.CreateKeyEx(  # type: ignore[attr-defined]
                hklm,
                subkey,
                0,
                winreg_mod.KEY_SET_VALUE,  # type: ignore[attr-defined]
            ) as key:
                winreg_mod.SetValueEx(  # type: ignore[attr-defined]
                    key,
                    value_name,
                    0,
                    winreg_mod.REG_SZ,
                    value_data,  # type: ignore[attr-defined]
                )
        with winreg_mod.CreateKeyEx(  # type: ignore[attr-defined]
            hklm,
            FIREFOX_DOH_POLICY_KEY,
            0,
            winreg_mod.KEY_SET_VALUE,  # type: ignore[attr-defined]
        ) as ff_key:
            for val_name, val_dword in FIREFOX_DOH_VALUES:
                winreg_mod.SetValueEx(  # type: ignore[attr-defined]
                    ff_key,
                    val_name,
                    0,
                    winreg_mod.REG_DWORD,
                    val_dword,  # type: ignore[attr-defined]
                )
        return True
    except OSError:
        return False


def remove_browser_doh_policies(reg_module: object | None = None) -> bool:
    """Xóa các khóa chính sách tắt DoH khi gỡ chế độ bảo vệ hợp pháp."""
    winreg_mod = reg_module
    if winreg_mod is None:
        if sys.platform != "win32":
            return False
        import winreg as winreg_mod  # type: ignore[no-redef]

    hklm = winreg_mod.HKEY_LOCAL_MACHINE  # type: ignore[attr-defined]
    for subkey, value_name, _ in CHROMIUM_DOH_POLICIES:
        try:
            with winreg_mod.OpenKey(  # type: ignore[attr-defined]
                hklm,
                subkey,
                0,
                winreg_mod.KEY_SET_VALUE,  # type: ignore[attr-defined]
            ) as key:
                winreg_mod.DeleteValue(key, value_name)  # type: ignore[attr-defined]
        except OSError:
            pass
    try:
        with winreg_mod.OpenKey(  # type: ignore[attr-defined]
            hklm,
            FIREFOX_DOH_POLICY_KEY,
            0,
            winreg_mod.KEY_SET_VALUE,  # type: ignore[attr-defined]
        ) as ff_key:
            for val_name, _ in FIREFOX_DOH_VALUES:
                try:
                    winreg_mod.DeleteValue(ff_key, val_name)  # type: ignore[attr-defined]
                except OSError:
                    pass
    except OSError:
        pass
    return True


def set_loopback_dns(runner: CommandRunner = run_system_command) -> bool:
    """Trỏ cả DNS IPv4 (127.0.0.1) và DNS IPv6 (::1) trên các card mạng đang hoạt động."""
    script = (
        "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
        "Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @('127.0.0.1', '::1') "
        "}; Clear-DnsClientCache"
    )
    res = runner([_powershell_binary(), "-NoProfile", "-Command", script])
    return res.returncode == 0


def reset_system_dns(runner: CommandRunner = run_system_command) -> bool:
    """Khôi phục DNS của tất cả card mạng về DHCP mặc định."""
    script = (
        "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
        "Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses "
        "}; Clear-DnsClientCache"
    )
    res = runner([_powershell_binary(), "-NoProfile", "-Command", script])
    return res.returncode == 0


def flush_dns_cache(runner: CommandRunner = run_system_command) -> bool:
    """Xóa câu trả lời DNS cũ của Windows khi bắt đầu và khi hết tạm nghỉ (F4)."""
    try:
        return runner([_system32_binary("ipconfig.exe"), "/flushdns"]).returncode == 0
    except OSError:
        return False


def ensure_loopback_dns(runner: CommandRunner = run_system_command) -> bool:
    """Canh gác chống đổi DNS thủ công: kiểm tra nếu lệch khỏi 127.0.0.1 / ::1 thì tự đặt lại."""
    check_script = (
        "$bad = Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
        "$v4 = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses; "
        "if ($v4 -notcontains '127.0.0.1') { $_.Name } "
        "}; if ($bad) { exit 1 } else { exit 0 }"
    )
    res = runner([_powershell_binary(), "-NoProfile", "-Command", check_script])
    if res.returncode != 0:
        return set_loopback_dns(runner=runner)
    return True


def default_upstream_state_path() -> Path:
    override = os.environ.get("OGK_UPSTREAM_STATE")
    if override:
        return Path(override)
    program_data = os.environ.get("ProgramData")
    if program_data:
        return Path(program_data) / "OpenGuardKids" / "dns_upstream.json"
    return Path(__file__).resolve().with_name("dns_upstream.json")


def is_valid_upstream_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except (ValueError, AttributeError):
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast)


def save_upstream_dns(upstream_ip: str, path: Path | None = None) -> bool:
    if not is_valid_upstream_ipv4(upstream_ip):
        return False
    target = default_upstream_state_path() if path is None else path
    tmp = target.with_suffix(target.suffix + ".tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"upstream_ip": upstream_ip.strip()}, indent=2)
        with tmp.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        return True
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return False


def load_saved_upstream_dns(path: Path | None = None) -> str | None:
    target = default_upstream_state_path() if path is None else path
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    raw = data.get("upstream_ip") if isinstance(data, dict) else None
    if isinstance(raw, str) and is_valid_upstream_ipv4(raw):
        return raw.strip()
    return None


def detect_system_upstream_dns(runner: CommandRunner = run_system_command) -> str | None:
    """Phát hiện địa chỉ DNS IPv4 thật của card mạng đang hoạt động TRƯỚC khi đổi về 127.0.0.1."""
    if sys.platform != "win32" and runner is run_system_command:
        return None
    script = (
        "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
        "(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses "
        "} | Where-Object { $_ -and $_ -notlike '127.*' -and $_ -ne '0.0.0.0' } "
        "| Select-Object -First 1"
    )
    res = runner([_powershell_binary(), "-NoProfile", "-Command", script])
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        candidate = line.strip()
        if is_valid_upstream_ipv4(candidate):
            return candidate
    return None


def resolve_upstream_dns(
    upstream_ip: str | None = None,
    *,
    fallback: str = "10.0.2.3",
    runner: CommandRunner = run_system_command,
    state_path: Path | None = None,
) -> str:
    """Xác định DNS Upstream thật an toàn (tránh hardcode 10.0.2.3 gây mất mạng trên Wi-Fi/LAN)."""
    if upstream_ip and is_valid_upstream_ipv4(upstream_ip):
        return upstream_ip.strip()
    env_override = os.environ.get("OGK_UPSTREAM", "").strip()
    if env_override and is_valid_upstream_ipv4(env_override):
        return env_override
    detected = detect_system_upstream_dns(runner=runner)
    if detected:
        save_upstream_dns(detected, path=state_path)
        return detected
    saved = load_saved_upstream_dns(path=state_path)
    if saved:
        return saved
    return fallback


def enable_all_protections(
    upstream_ip: str | None = None,
    runner: CommandRunner = run_system_command,
    reg_module: object | None = None,
    state_path: Path | None = None,
) -> dict[str, bool]:
    target_upstream = resolve_upstream_dns(
        upstream_ip=upstream_ip, runner=runner, state_path=state_path
    )
    dns_ok = set_loopback_dns(runner=runner)
    if not dns_ok:
        reset_system_dns(runner=runner)
        return {
            "dns": False,
            "firewall": False,
            "browser_doh_policy": False,
        }
    fw_ok = apply_firewall_rules(upstream_ip=target_upstream, runner=runner)
    if not fw_ok:
        remove_firewall_rules(runner=runner)
    doh_ok = apply_browser_doh_policies(reg_module=reg_module)
    return {
        "dns": dns_ok,
        "firewall": fw_ok,
        "browser_doh_policy": doh_ok,
    }


def disable_all_protections(
    runner: CommandRunner = run_system_command,
    reg_module: object | None = None,
) -> dict[str, bool]:
    return {
        "firewall": remove_firewall_rules(runner=runner),
        "browser_doh_policy": remove_browser_doh_policies(reg_module=reg_module),
        "dns": reset_system_dns(runner=runner),
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    action = args[0].lower() if args else "enable"
    if action == "enable":
        status = enable_all_protections()
        print(f"OGK DNS protection enabled: {status}")
        return 0 if all(status.values()) else 1
    if action == "disable":
        status = disable_all_protections()
        print(f"OGK DNS protection disabled: {status}")
        return 0
    if action == "watchdog":
        ok = ensure_loopback_dns()
        print(f"OGK DNS watchdog check: ok={ok}")
        return 0 if ok else 1
    print("Usage: python dns_guard.py [enable|disable|watchdog]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
