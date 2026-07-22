#ifndef IPS_RESPONSE_H
#define IPS_RESPONSE_H

#include <stdbool.h>
#include <stdint.h>
#include "common.h"

// Forward declaration of pcap_t handle to maintain clean include boundaries
typedef struct pcap pcap_t;

/**
 * @brief Synthesizes and transmits a raw TCP RST packet to terminate an active connection.
 */
bool ips_send_tcp_rst(pcap_t* handle, 
                      const char* src_ip, uint16_t src_port, 
                      const char* dst_ip, uint16_t dst_port, 
                      uint32_t seq_num);

/**
 * @brief Adds an inbound kernel-level firewall block rule for a malicious IP address using Windows Firewall.
 */
bool ips_add_kernel_block_rule(const char* target_ip);

/**
 * @brief Removes a previously added kernel firewall block rule.
 */
bool ips_remove_kernel_block_rule(const char* target_ip);

/**
 * @brief Clears all SecTool active firewall block rules from the OS kernel.
 */
void ips_clear_all_kernel_rules(void);

#endif // IPS_RESPONSE_H