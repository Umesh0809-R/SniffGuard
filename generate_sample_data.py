"""Generate a realistic Wireshark-style sample network traffic CSV file."""

from pathlib import Path
import random
import pandas as pd

OUTPUT_PATH = Path(__file__).resolve().parent / "data" / "sample_traffic.csv"

INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 26)]
EXTERNAL_IPS = ["93.184.216.34", "104.21.45.12", "172.217.14.206", "151.101.1.69", "8.8.8.8"]
SUSPICIOUS_IPS = ["185.220.101.4", "45.155.205.233", "10.0.0.99"]
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389, 8080]


def _make_normal_packet(rng: random.Random) -> dict:
    """Create one normal HTTP, DNS, TCP, or TLS packet."""
    protocol = rng.choices(["TCP", "TLS", "HTTP", "DNS"], weights=[0.35, 0.30, 0.20, 0.15])[0]
    src = rng.choice(INTERNAL_IPS)
    dst = "8.8.8.8" if protocol == "DNS" else rng.choice(EXTERNAL_IPS)

    if rng.random() < 0.45:
        src, dst = dst, src

    if protocol == "DNS":
        length = rng.randint(64, 180)
        domain = rng.choice(["example.com", "api.github.com", "cdn.cloudflare.net", "docs.python.org"])
        info = rng.choice([f"Standard query 0x{rng.randint(1000, 9999):04x} A {domain}", f"Standard query response A {domain}"])
    elif protocol == "HTTP":
        length = rng.randint(140, 1280)
        info = rng.choice(["GET /index.html HTTP/1.1", "GET /api/v1/status HTTP/1.1", "HTTP/1.1 200 OK (application/json)"])
    elif protocol == "TLS":
        length = rng.randint(96, 1420)
        info = rng.choice(["Application Data", "Client Hello", "Server Hello, Certificate"])
    else:
        length = rng.randint(54, 1460)
        port = rng.choice([80, 443, 8443])
        info = f"{port} -> {rng.randint(49152, 65535)} [ACK] Seq=1 Ack=1 Win=65535 Len={max(0, length - 54)}"

    return {"Source": src, "Destination": dst, "Protocol": protocol, "Length": length, "Info": info}


def generate_traffic(total_packets: int = 1000, seed: int = 42) -> pd.DataFrame:
    """Generate a Wireshark-style DataFrame with ~95% normal and ~5% suspicious packets."""
    rng = random.Random(seed)
    suspicious_target = max(1, int(total_packets * 0.05))
    normal_target = total_packets - suspicious_target

    # Build normal traffic timeline
    packets = []
    current_time = 0.0
    for _ in range(normal_target):
        current_time += rng.uniform(0.02, 0.30)
        pkt = _make_normal_packet(rng)
        pkt["Time"] = current_time
        packets.append(pkt)

    # 1. Abnormally large packets (~30% of suspicious traffic)
    large_count = suspicious_target // 3
    for _ in range(large_count):
        t = rng.uniform(2.0, current_time)
        packets.append(
            {
                "Time": t,
                "Source": rng.choice(INTERNAL_IPS),
                "Destination": rng.choice(SUSPICIOUS_IPS),
                "Protocol": rng.choice(["TCP", "HTTP"]),
                "Length": rng.randint(5000, 15000),
                "Info": "TCP segment of a reassembled PDU [Abnormally Large Payload]",
            }
        )

    # 2. Rapid port-scan bursts (~40% of suspicious traffic)
    scan_count = (suspicious_target * 2) // 5
    burst_start = rng.uniform(5.0, max(6.0, current_time * 0.7))
    attacker = rng.choice(SUSPICIOUS_IPS)
    target_host = rng.choice(INTERNAL_IPS)
    for i in range(scan_count):
        burst_start += rng.uniform(0.0001, 0.0005)
        port = SCAN_PORTS[i % len(SCAN_PORTS)]
        packets.append(
            {
                "Time": burst_start,
                "Source": attacker,
                "Destination": target_host,
                "Protocol": "TCP",
                "Length": 60,
                "Info": f"{rng.randint(40000, 60000)} -> {port} [SYN] Seq=0 Win=1024 Len=0 [Port Scan]",
            }
        )

    # 3. Unusual protocols (remaining suspicious traffic)
    unusual_count = suspicious_target - large_count - scan_count
    unusual_templates = [
        ("TELNET", 112, "Telnet Data: root login attempt"),
        ("ICMP", 1480, "Echo (ping) request id=0x0001 seq=1/256 [Oversized ICMP]"),
        ("IRC", 240, "PRIVMSG #c2-channel :beacon check-in"),
        ("SMB", 320, "Negotiate Protocol Request [Lateral Movement Probe]"),
    ]
    for _ in range(unusual_count):
        proto, length, info = rng.choice(unusual_templates)
        packets.append(
            {
                "Time": rng.uniform(1.0, current_time),
                "Source": rng.choice(SUSPICIOUS_IPS),
                "Destination": rng.choice(INTERNAL_IPS),
                "Protocol": proto,
                "Length": length,
                "Info": info,
            }
        )

    df = pd.DataFrame(packets).sort_values("Time", kind="mergesort").reset_index(drop=True)
    df.insert(0, "No.", range(1, len(df) + 1))
    df["Time"] = df["Time"].round(6)
    return df[["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]]


def main() -> None:
    """Generate sample Wireshark CSV and save it to data/sample_traffic.csv."""
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df = generate_traffic()
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"Generated {len(df)} packets at {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
