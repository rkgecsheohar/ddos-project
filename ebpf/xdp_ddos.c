#include <uapi/linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/if_ether.h>

#define MAX_PKTS_PER_SEC 1000

// BCC Map Definitions
BPF_HASH(ip_count, u32, u64, 10240);
BPF_HASH(blocked_ips, u32, u8, 10240);

// XDP Program function (No SEC macros needed in BCC)
int xdp_ddos_filter(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;

    // Check if the packet is large enough to contain an Ethernet header
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Only process IPv4 packets
    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);

    // Check if the packet is large enough to contain an IP header
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    u32 src_ip = ip->saddr;

    // BCC Syntax: Map Lookup for blocked IPs
    u8 *blocked = blocked_ips.lookup(&src_ip);

    if (blocked) {
        return XDP_DROP; // Drop the packet if IP is in the blocklist
    }

    u64 init_val = 1;
    
    // BCC Syntax: Map Lookup for packet count
    u64 *count = ip_count.lookup(&src_ip);

    if (!count) {
        // BCC Syntax: Map Update (first packet seen from this IP)
        ip_count.update(&src_ip, &init_val);
    } else {
        // Increment the packet counter
        __sync_fetch_and_add(count, 1);

        // Check against our DDoS threshold
        if (*count > MAX_PKTS_PER_SEC) {
            u8 val = 1;
            // BCC Syntax: Add IP to blocklist map
            blocked_ips.update(&src_ip, &val);
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}
