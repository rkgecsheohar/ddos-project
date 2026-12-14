import os
import time
import socket
import struct

from bcc import BPF
from pyroute2 import IPRoute
from exporter import start_exporter

INTERFACE = "wlp2s0"   # Using loopback for local testing as discussed!

# Use absolute path to point to the C source file (.c)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BPF_SRC = os.path.join(BASE_DIR, "../ebpf/xdp_ddos.c")

if not os.path.exists(BPF_SRC):
    print(f"[-] Error: Could not find C source file at {BPF_SRC}")
    exit(1)

# Compile and load the eBPF program on the fly
print("[*] Compiling and Loading eBPF program...")
try:
    b = BPF(src_file=BPF_SRC, cflags=["-Wno-duplicate-decl-specifier"])
except Exception as e:
    print(f"[-] Compilation failed: {e}")
    exit(1)

# Load the XDP function
fn = b.load_func("xdp_ddos_filter", BPF.XDP)

ipr = IPRoute()
try:
    idx = ipr.link_lookup(ifname=INTERFACE)[0]
except IndexError:
    print(f"[-] Error: Interface {INTERFACE} not found.")
    exit(1)

# Attach XDP program to the interface
ipr.link("set", index=idx, xdp_fd=fn.fd)
print(f"[+] XDP attached successfully on {INTERFACE}")

# Get maps from the BPF program
ip_map = b.get_table("ip_count")
block_map = b.get_table("blocked_ips")

# Start metrics exporter
print("[*] Starting exporter...")
start_exporter(ip_map, block_map)

# --- AUTO-RESET CONFIGURATION ---
RESET_INTERVAL = 60  # seconds
last_reset = time.time()
# --------------------------------

try:
    while True:
        current_time = time.time()

        # Check if it's time to reset the firewall
        if current_time - last_reset >= RESET_INTERVAL:
            print("\n[!] 60s Cooldown: Resetting all eBPF maps...")
            block_map.clear() # Stop dropping packets
            ip_map.clear()    # Reset packet counters
            last_reset = current_time

        print("\nCurrently Blocked IPs:")
        
        blocked_list = list(block_map.items())
        if not blocked_list:
            print("  (None)")
        else:
            for k, _ in blocked_list:
                # Big-endian conversion
                ip = socket.inet_ntoa(struct.pack("!I", k.value))
                print(f"  - {ip}")

        time.sleep(5)

except KeyboardInterrupt:
    print("\n[-] Keyboard interrupt detected. Removing XDP...")
finally:
    if 'idx' in locals():
        ipr.link("set", index=idx, xdp_fd=-1)
        print("[-] XDP program detached. Exiting.")