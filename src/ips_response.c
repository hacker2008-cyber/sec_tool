#include "ips_response.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#define HAVE_REMOTE
#include <pcap.h>

// Helper for 16-bit 1's complement checksum calculation
static uint16_t calculate_checksum(const uint16_t* ptr, size_t nbytes) {
    uint32_t sum = 0;
    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }
    if (nbytes == 1) {
        sum += *(const uint8_t*)ptr;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

bool ips_send_tcp_rst(pcap_t* handle, 
                      const char* src_ip, uint16_t src_port, 
                      const char* dst_ip, uint16_t dst_port, 
                      uint32_t seq_num) {
    if (!handle || !src_ip || !dst_ip) return false;

    // Fixed size: Ethernet (14) + IPv4 (20) + TCP (20) = 54 bytes
    uint8_t frame[54];
    memset(frame, 0, sizeof(frame));

    // 1. Ethernet Header (Broadcast L2 destination for local wire transmission)
    uint8_t dst_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t src_mac[6] = {0x00, 0x50, 0x56, 0xC0, 0x00, 0x01};
    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);
    frame[12] = 0x08; // EtherType: IPv4 (0x0800)
    frame[13] = 0x00;

    // 2. IPv4 Header
    uint8_t* ip = frame + 14;
    ip[0] = 0x45; // IPv4, 20-byte header
    ip[1] = 0x00; // TOS
    ip[2] = 0x00; // Total length: 40 bytes (IP + TCP)
    ip[3] = 40;
    ip[4] = 0x1A; // ID
    ip[5] = 0x2B;
    ip[6] = 0x00; // Flags / Fragment
    ip[7] = 0x00;
    ip[8] = 64;   // TTL
    ip[9] = 6;    // Protocol: TCP

    uint32_t saddr = inet_addr(src_ip);
    uint32_t daddr = inet_addr(dst_ip);
    memcpy(ip + 12, &saddr, 4);
    memcpy(ip + 16, &daddr, 4);

    uint16_t ip_chk = calculate_checksum((const uint16_t*)ip, 20);
    memcpy(ip + 10, &ip_chk, 2);

    // 3. TCP Header
    uint8_t* tcp = frame + 34;
    uint16_t sp = htons(src_port);
    uint16_t dp = htons(dst_port);
    uint32_t seq = htonl(seq_num);

    memcpy(tcp, &sp, 2);
    memcpy(tcp + 2, &dp, 2);
    memcpy(tcp + 4, &seq, 4);
    tcp[12] = 0x50; // Data offset: 20 bytes
    tcp[13] = 0x04; // Flags: TCP RST (0x04)

    // 4. TCP Pseudo-Header Checksum
    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t zero;
        uint8_t proto;
        uint16_t len;
    } pseudo;

    pseudo.src = saddr;
    pseudo.dst = daddr;
    pseudo.zero = 0;
    pseudo.proto = 6;
    pseudo.len = htons(20);

    uint32_t sum = 0;
    const uint16_t* p = (const uint16_t*)&pseudo;
    for (int i = 0; i < 6; i++) sum += p[i];
    
    const uint16_t* t = (const uint16_t*)tcp;
    for (int i = 0; i < 10; i++) sum += t[i];

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    uint16_t tcp_chk = (uint16_t)(~sum);
    memcpy(tcp + 16, &tcp_chk, 2);

    // Transmit synthesized frame onto wire
    return (pcap_sendpacket(handle, frame, sizeof(frame)) == 0);
}

bool ips_add_kernel_block_rule(const char* target_ip) {
    if (!target_ip || strlen(target_ip) == 0) return false;

    char command[512];
    snprintf(command, sizeof(command),
             "netsh advfirewall firewall add rule name=\"SecTool_Block_%s\" dir=in action=block remoteip=%s enable=yes >NUL 2>&1",
             target_ip, target_ip);

    int res = system(command);
    if (res == 0) {
        printf("[+] Active IPS: Kernel firewall rule applied to block IP: %s\n", target_ip);
        return true;
    }
    return false;
}

bool ips_remove_kernel_block_rule(const char* target_ip) {
    if (!target_ip || strlen(target_ip) == 0) return false;

    char command[512];
    snprintf(command, sizeof(command),
             "netsh advfirewall firewall delete rule name=\"SecTool_Block_%s\" >NUL 2>&1",
             target_ip);

    return (system(command) == 0);
}

void ips_clear_all_kernel_rules(void) {
    system("netsh advfirewall firewall delete rule name=all | findstr SecTool_Block >NUL 2>&1");
}