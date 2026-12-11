# Sentinel live feature schema (foundation v1.1.0)

This document defines the canonical live feature names emitted by `FlowTracker`. Model manifests must map the trained model's feature columns onto these names. These definitions describe this implementation, not a claim of exact CICFlowMeter/CICIDS or CIC-MALMem parity.

## Network flow features

The flow identity is a bidirectional 5-tuple: `(IP A, port A, IP B, port B, transport protocol)`. The first observed packet determines forward direction; reverse-direction packets count as backward. The flow expires after the configured idle timeout (default 5 seconds) or is rolled after the maximum duration (default 120 seconds). A maintenance loop expires idle flows even when the NIC is otherwise quiet.

Packet length is the serialized network-layer IP/IPv6 packet length measured from the Scapy IP/IPv6 layer. It excludes Ethernet framing. Byte totals therefore represent the packet lengths observed by the capture adapter, not application payload bytes.

| Canonical feature | Type / unit | Definition |
|---|---|---|
| `flow_duration` | float, seconds | Last packet timestamp minus first packet timestamp. |
| `total_fwd_packets` | integer, packets | Packets matching the first packet's direction. |
| `total_bwd_packets` | integer, packets | Packets matching the reverse direction. |
| `total_fwd_bytes` | integer, bytes | Sum of forward network-layer packet lengths. |
| `total_bwd_bytes` | integer, bytes | Sum of backward network-layer packet lengths. |
| `total_packets` | integer, packets | Total packets in the flow. |
| `total_bytes` | integer, bytes | Sum of network-layer packet lengths in the flow. |
| `flow_packets_per_second` | float, packets/s | Total packets divided by duration; denominator is clamped to 1 microsecond. |
| `flow_bytes_per_second` | float, bytes/s | Total bytes divided by duration; denominator is clamped to 1 microsecond. |
| `fwd_packet_length_min`, `fwd_packet_length_max`, `fwd_packet_length_mean`, `fwd_packet_length_std` | float, bytes | Population statistics of forward network-layer packet lengths. Empty directions yield zero. |
| `bwd_packet_length_min`, `bwd_packet_length_max`, `bwd_packet_length_mean`, `bwd_packet_length_std` | float, bytes | Population statistics of backward network-layer packet lengths. Empty directions yield zero. |
| `packet_length_min`, `packet_length_max`, `packet_length_mean`, `packet_length_std` | float, bytes | Population statistics across all packet lengths. |
| `flow_iat_mean`, `flow_iat_std`, `flow_iat_min`, `flow_iat_max` | float, seconds | Inter-arrival time between consecutive packets as observed by the flow tracker. |
| `fwd_iat_mean`, `fwd_iat_std`, `fwd_iat_min`, `fwd_iat_max` | float, seconds | Inter-arrival time between consecutive forward packets. |
| `bwd_iat_mean`, `bwd_iat_std`, `bwd_iat_min`, `bwd_iat_max` | float, seconds | Inter-arrival time between consecutive backward packets. |
| `syn_count`, `ack_count`, `fin_count`, `rst_count`, `psh_count`, `urg_count` | integer, count | TCP flag counts across captured packets. SYN-ACK contributes to both SYN and ACK counts. Non-TCP packets contribute zero. |
| `protocol` | integer, IANA IP protocol number | First packet's protocol number (e.g. TCP=6, UDP=17, ICMP=1, ICMPv6=58). |
| `src_port`, `dst_port` | integer, port | Source and destination ports of the first packet. Zero where no transport ports are available. |
| `ttl_mean`, `ttl_std` | float, hop-limit | Mean and population standard deviation of observed IPv4 TTL / IPv6 hop-limit values. |

`OnlineStats.std` uses population standard deviation (`ddof=0`). Out-of-order timestamps are clamped to zero for inter-arrival differences; flow end time remains the maximum observed timestamp.

## Endpoint process snapshot features

The live endpoint module currently emits these canonical fields for each sampled process:

| Canonical feature | Type / unit | Definition |
|---|---|---|
| `pid`, `ppid` | integer | Process and parent process identifiers. |
| `cpu_percent` | float, percent | psutil process CPU percentage at collection time. |
| `memory_rss` | integer, bytes | Resident set size. |
| `memory_percent` | float, percent | Process RSS as a percentage of physical memory. |
| `num_threads` | integer, count | Current process thread count. |
| `open_files_count` | integer, count | Number of open files visible to the collector. |
| `network_connections_count` | integer, count | Number of network connections visible to the collector. |
| `num_handles` | integer, count | OS process handle count where supported; otherwise reported as zero. |
| `process_age_seconds` | float, seconds | Current collection time minus process creation time. |
| `executable_path_length` | integer, characters | Length of executable path string. |
| `command_line_length` | integer, characters | Length of joined command-line string. |
| `process_name_length` | integer, characters | Length of process name. |
| `username_length` | integer, characters | Length of username string. |

The process collector runs every 8 seconds by default. These are process metadata, not memory-dump features. Platform differences in access permissions and field support must be considered during model training and validation.

## Compatibility gate

Before loading a trained model, agents must document for every training column:

1. Original feature definition and units from the training extractor.
2. Matching canonical live feature (or a new implementation needed to create it).
3. Directionality, timeouts, header/payload conventions, and missing-value handling.
4. Whether scaling, encoding, feature selection, or other preprocessing is bundled with the estimator.

A name-only match is insufficient. If a feature cannot be computed live, the model must remain disconnected until the feature is correctly implemented or the model is retrained for the available schema.
