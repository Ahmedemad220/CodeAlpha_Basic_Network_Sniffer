from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list

def packet_callback(packet):
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        protocol_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto))
        print(f"[+] {src_ip} -> {dst_ip} | Protocol: {protocol_name}")
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            try:
                payload = bytes(packet[TCP].payload if packet.haslayer(TCP) else packet[UDP].payload)
                if payload:
                    print(f"    Payload: {payload[:50]!r}")  # show first 50 bytes
            except Exception as e:
                print(f"    [!] Error reading payload: {e}")
if __name__ == "__main__":
    print("Available interfaces:")
    for iface in get_if_list():
        print(f" - {iface}")
    print("\nStarting packet sniffer on Wi-Fi... Press Ctrl+C to stop.\n")
    sniff(iface="Wi-Fi", prn=packet_callback, store=False)
