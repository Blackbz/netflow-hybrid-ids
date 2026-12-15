"""
Local LAN / Wi-Fi Test Helper for NetFlow Hybrid IDS.

Automatically detects your active Windows network interface, local IP,
and real default gateway from the OS routing table so UDP test packets
traverse the exact physical NIC (Wi-Fi or Ethernet) captured by Scapy.

Usage:
    python scripts/test_ids_local.py
"""
import ipaddress
import socket
import time

try:
    from scapy.all import conf
except ImportError:
    conf = None


def detect_active_network() -> tuple[str, str, str]:
    """Return (interface_name, local_ip, gateway_ip) for the active Windows NIC."""
    if conf is not None:
        try:
            iface, local_ip, gateway_ip = conf.route.route("0.0.0.0")
            iface_name = getattr(iface, "name", str(iface))
            if local_ip and local_ip != "0.0.0.0":
                target = gateway_ip if (gateway_ip and gateway_ip != "0.0.0.0") else local_ip
                return iface_name, local_ip, target
        except Exception:
            pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        parts = local_ip.split(".")
        gateway_guess = f"{parts[0]}.{parts[1]}.{parts[2]}.254" if len(parts) == 4 else "127.0.0.1"
        return "Wi-Fi", local_ip, gateway_guess
    except OSError:
        return "Wi-Fi", "127.0.0.1", "127.0.0.1"


PROFILES = {
    "1": ("DDoS test profile (UDP port 8080)", 8080, b"TEST_PAYLOAD_" * 60),
    "2": ("Botnet test profile (UDP port 5353)", 5353, b"TEST_BEACON_01"),
    "3": ("Infiltration test profile (UDP port 8443)", 8443, b"TEST_STREAM_" * 90),
}


def run_lan_test(local_ip: str, target_ip: str, iface_name: str, port: int, payload: bytes, duration: int = 12) -> None:
    ip_obj = ipaddress.ip_address(target_ip)
    if not (ip_obj.is_private or ip_obj.is_loopback):
        raise ValueError("Target IP must be a private RFC 1918 LAN or loopback address.")

    print(f"\n[+] Binding to local IP {local_ip} -> sending UDP packets to {target_ip}:{port} for {duration}s...")
    print(f"[!] IMPORTANT: In the web dashboard, select '{iface_name}' and click 'Load Data' NOW!\n")

    sent = 0
    end_time = time.time() + duration
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if local_ip != "127.0.0.1":
            try:
                sock.bind((local_ip, 0))
            except OSError:
                pass
        while time.time() < end_time:
            try:
                sock.sendto(payload, (target_ip, port))
                sent += 1
            except OSError:
                pass
            time.sleep(0.002)

    print(f"[OK] Sent {sent} packets (~{sent / duration:.1f} pkt/s) on interface '{iface_name}'.")


if __name__ == "__main__":
    iface_name, local_ip, gateway_ip = detect_active_network()
    print("============================================================")
    print("        NETFLOW HYBRID IDS - LOCAL NIC TEST HELPER          ")
    print("============================================================")
    print(f"Active NIC to select in browser : {iface_name}")
    print(f"Your PC local IP address        : {local_ip}")
    print(f"Real router gateway target      : {gateway_ip}")
    print("------------------------------------------------------------")
    for key, (label, _, _) in PROFILES.items():
        print(f"{key} - {label}")
    print("============================================================")

    choice = input("Select test profile (1-3): ").strip()
    if choice not in PROFILES:
        print("Invalid selection.")
        raise SystemExit(1)

    _, port, payload = PROFILES[choice]
    input(f"\nPress [ENTER] to start the 12-second test on '{iface_name}'...")
    run_lan_test(local_ip, gateway_ip, iface_name, port, payload, duration=12)
