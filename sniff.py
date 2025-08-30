from scapy.all import sniff, IP, TCP, UDP
from tqdm import tqdm
import datetime

# File to store the logged packets
log_file = "packet_log.txt"

def packet_callback(packet):
    """
    This function is called for every packet that is sniffed and logs its details to a file.
    """
    # Get the current timestamp
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Open the log file in append mode
    with open(log_file, "a") as f:
        f.write("-" * 50 + "\n")
        f.write(f"Timestamp: {timestamp}\n")

        # Check for the IP layer
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            protocol = packet[IP].proto

            f.write(f"Source IP: {src_ip}\n")
            f.write(f"Destination IP: {dst_ip}\n")
            
            # Check for TCP/UDP and log protocol and payload
            if protocol == 6:
                proto_name = "TCP"
                f.write(f"Protocol: {proto_name}\n")
                if packet[TCP].payload:
                    payload = bytes(packet[TCP].payload)
                    f.write(f"Payload: {payload.hex()}\n")
            elif protocol == 17:
                proto_name = "UDP"
                f.write(f"Protocol: {proto_name}\n")
                if packet[UDP].payload:
                    payload = bytes(packet[UDP].payload)
                    f.write(f"Payload: {payload.hex()}\n")
            else:
                f.write(f"Protocol: Other ({protocol})\n")
        
        f.write("-" * 50 + "\n\n")

    # You can still print to the console for real-time monitoring
    # This is optional but useful for a quick check.
    if IP in packet:
        print(f"Captured packet from {packet[IP].src} to {packet[IP].dst}")

def main():
    """
    Main function to start the packet sniffer.
    """
    print("Starting packet sniffer... All captured data will be logged to 'packet_log.txt'. Press Ctrl+C to stop.")
    try:
        # Use tqdm to show a progress bar
        with tqdm(total=50, desc="Packets Captured") as pbar:
            sniff(count=50, prn=lambda p: [pbar.update(1), packet_callback(p)], store=False)
        print("\nPacket sniffing complete.")
    except KeyboardInterrupt:
        print("\nSniffing stopped by user.")
    except Exception as e:
        print(f"\nAn error occurred: {e}")

if __name__ == "__main__":
    main()
