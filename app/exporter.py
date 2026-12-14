import time
import threading
from prometheus_client import start_http_server, Gauge

def start_exporter(ip_map, block_map, port=8000):
    """
    Starts a Prometheus exporter on the specified port.
    It runs a background thread to constantly update the metrics from the eBPF maps.
    """
    # Define a Prometheus metric
    blocked_ips_gauge = Gauge('xdp_blocked_ips_total', 'Total number of currently blocked IPs')

    def update_metrics():
        while True:
            # Update the gauge with the current number of blocked IPs
            blocked_count = len(list(block_map.items()))
            blocked_ips_gauge.set(blocked_count)
            time.sleep(2)

    # Start the HTTP server to expose metrics on all interfaces
    # addr='0.0.0.0' allows external connections (like from Docker containers)
    start_http_server(port, addr='0.0.0.0')
    print(f"[+] Prometheus metrics exporter running on http://0.0.0.0:{port}/metrics")

    # Run the metric updater in a background thread
    metrics_thread = threading.Thread(target=update_metrics, daemon=True)
    metrics_thread.start()
