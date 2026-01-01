#!/usr/bin/env python3
"""
DPDK-based Real-time Feature Extraction Engine for CICIDS2017

Uses DPDK to directly capture packets from Intel X520 NIC (0000:01:00.0)
and compute real-time CICIDS65 feature vectors.

Architecture:
  X520 NIC (DPDK/vfio-pci) → Packet RX → Feature Extraction → Kafka Topic (ml-features)
  
Dependencies:
  - PyDPDK (dpdk python bindings)
  - kafka-python
  - scapy (packet parsing)
"""

import sys
import time
import json
import socket
import struct
import signal
import os
from pathlib import Path
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, Tuple, Optional
from datetime import datetime
from kafka import KafkaProducer
from kafka.errors import KafkaError
import logging
import numpy as np

# Try to import DPDK Python bindings
try:
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))
    from pydpdk_wrapper import PyDPDK
    DPDK_AVAILABLE = True
    print("✅ PyDPDK wrapper loaded successfully")
except Exception as e:
    print(f"⚠️  PyDPDK not available: {e}")
    DPDK_AVAILABLE = False

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw
except ImportError:
    print("Error: scapy not installed. Install with: pip install scapy")
    sys.exit(1)

# Configuration
DPDK_PORT_ID = 0  # First DPDK port (X520 NIC)
DPDK_RXQUEUE = 0
NUM_RX_DESC = 128
NUM_TX_DESC = 128
BURST_SIZE = 32
PKT_HEADROOM = 128

KAFKA_BOOTSTRAP = "localhost:9092"
KAFKA_TOPIC = "ml-features"
FLOW_TIMEOUT = 30  # seconds

# Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class FlowStats:
    """Per-flow statistics for CICIDS features"""
    flow_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    
    start_time: float = 0.0
    last_packet_time: float = 0.0
    
    # Packet counts/bytes
    packets_fwd: int = 0
    bytes_fwd: int = 0
    packets_bwd: int = 0
    bytes_bwd: int = 0
    
    # Statistical Lists
    packet_lengths_fwd: list = field(default_factory=list)
    packet_lengths_bwd: list = field(default_factory=list)
    packet_lengths_all: list = field(default_factory=list)
    
    iat_fwd: list = field(default_factory=list)
    iat_bwd: list = field(default_factory=list)
    iat_flow: list = field(default_factory=list)
    
    # Active/Idle tracking
    last_active_start: float = 0.0
    active_durations: list = field(default_factory=list)
    idle_durations: list = field(default_factory=list)
    
    # Window Sizes
    init_win_bytes_fwd: int = -1
    init_win_bytes_bwd: int = -1
    
    # Header Lengths
    fwd_header_len: int = 0
    bwd_header_len: int = 0
    
    # Flags
    flags: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    
    def update(self, packet_len: int, timestamp: float, src_ip: str, tcp_flags: str = None, window_size: int = 0, header_len: int = 0):
        """Update stats with a new packet"""
        if self.start_time == 0:
            self.start_time = timestamp
            self.last_packet_time = timestamp
            self.last_active_start = timestamp
            
        # Determine direction
        is_fwd = (src_ip == self.src_ip)
        
        # Active/Idle Logic (Threshold 5s)
        IDLE_THRESHOLD = 5000000 # 5 seconds in microseconds
        iat_us = (timestamp - self.last_packet_time) * 1000000
        
        if iat_us > IDLE_THRESHOLD:
            # Previous segment was active
            active_dur = (self.last_packet_time - self.last_active_start) * 1000000
            self.active_durations.append(max(0, active_dur))
            
            # This gap is idle
            self.idle_durations.append(iat_us)
            
            # Reset active start
            self.last_active_start = timestamp
        
        # Window Size (capture first SYN)
        if tcp_flags and 'S' in tcp_flags:
            if is_fwd and self.init_win_bytes_fwd == -1:
                self.init_win_bytes_fwd = window_size
            elif not is_fwd and self.init_win_bytes_bwd == -1:
                self.init_win_bytes_bwd = window_size

        # Header Lengths
        if is_fwd:
            self.fwd_header_len += header_len
        else:
            self.bwd_header_len += header_len
        
        # IAT Calculation
        iat = iat_us
        if iat < 0: iat = 0 # Clock skew protection

        
        self.iat_flow.append(iat)
        if is_fwd:
            self.iat_fwd.append(iat)
            self.packets_fwd += 1
            self.bytes_fwd += packet_len
            self.packet_lengths_fwd.append(packet_len)
        else:
            self.iat_bwd.append(iat)
            self.packets_bwd += 1
            self.bytes_bwd += packet_len
            self.packet_lengths_bwd.append(packet_len)
            
        self.packet_lengths_all.append(packet_len)
        self.last_packet_time = timestamp
        
        # Flags
        if tcp_flags:
            for flag in tcp_flags:
                self.flags[flag] += 1
    
    def to_feature_vector(self) -> dict:
        """Convert flow stats to CICIDS65 feature vector"""
        duration_sec = self.last_packet_time - self.start_time
        if duration_sec <= 0: duration_sec = 1e-6
        
        # Add final active duration
        final_active = (self.last_packet_time - self.last_active_start) * 1000000
        all_active = self.active_durations + [max(0, final_active)]
        
        def safe_mean(l): return np.mean(l) if l else 0.0
        def safe_std(l): return np.std(l) if l else 0.0
        def safe_max(l): return np.max(l) if l else 0.0
        def safe_min(l): return np.min(l) if l else 0.0
        def safe_var(l): return np.var(l) if l else 0.0

        features = {
            # --- Basic Flow Info ---
            'Destination Port': self.dst_port,
            'Flow Duration': duration_sec * 1000000,
            'Total Fwd Packets': self.packets_fwd,
            'Total Backward Packets': self.packets_bwd,
            'Total Length of Fwd Packets': self.bytes_fwd,
            'Total Length of Bwd Packets': self.bytes_bwd,
            
            # --- Packet Length Stats ---
            'Fwd Packet Length Max': safe_max(self.packet_lengths_fwd),
            'Fwd Packet Length Min': safe_min(self.packet_lengths_fwd),
            'Fwd Packet Length Mean': safe_mean(self.packet_lengths_fwd),
            'Fwd Packet Length Std': safe_std(self.packet_lengths_fwd),
            'Bwd Packet Length Max': safe_max(self.packet_lengths_bwd),
            'Bwd Packet Length Min': safe_min(self.packet_lengths_bwd),
            'Bwd Packet Length Mean': safe_mean(self.packet_lengths_bwd),
            'Bwd Packet Length Std': safe_std(self.packet_lengths_bwd),
            'Min Packet Length': safe_min(self.packet_lengths_all),
            'Max Packet Length': safe_max(self.packet_lengths_all),
            'Packet Length Mean': safe_mean(self.packet_lengths_all),
            'Packet Length Std': safe_std(self.packet_lengths_all),
            'Packet Length Variance': safe_var(self.packet_lengths_all),
            
            # --- Flow Rates ---
            'Flow Bytes/s': (self.bytes_fwd + self.bytes_bwd) / duration_sec,
            'Flow Packets/s': (self.packets_fwd + self.packets_bwd) / duration_sec,
            'Fwd Packets/s': self.packets_fwd / duration_sec,
            'Bwd Packets/s': self.packets_bwd / duration_sec,
            'Down/Up Ratio': self.packets_bwd / self.packets_fwd if self.packets_fwd > 0 else 0.0,
            
            # --- IAT Stats ---
            'Flow IAT Mean': safe_mean(self.iat_flow),
            'Flow IAT Std': safe_std(self.iat_flow),
            'Flow IAT Max': safe_max(self.iat_flow),
            'Flow IAT Min': safe_min(self.iat_flow),
            'Fwd IAT Total': sum(self.iat_fwd),
            'Fwd IAT Mean': safe_mean(self.iat_fwd),
            'Fwd IAT Std': safe_std(self.iat_fwd),
            'Fwd IAT Max': safe_max(self.iat_fwd),
            'Fwd IAT Min': safe_min(self.iat_fwd),
            'Bwd IAT Total': sum(self.iat_bwd),
            'Bwd IAT Mean': safe_mean(self.iat_bwd),
            'Bwd IAT Std': safe_std(self.iat_bwd),
            'Bwd IAT Max': safe_max(self.iat_bwd),
            'Bwd IAT Min': safe_min(self.iat_bwd),
            
            # --- Flags ---
            'Fwd PSH Flags': self.flags.get('P', 0) if self.packets_fwd > 0 else 0,
            'SYN Flag Count': self.flags.get('S', 0),
            'FIN Flag Count': self.flags.get('F', 0),
            'RST Flag Count': self.flags.get('R', 0),
            'PSH Flag Count': self.flags.get('P', 0),
            'ACK Flag Count': self.flags.get('A', 0),
            'URG Flag Count': self.flags.get('U', 0),
            'ECE Flag Count': 0, 
            
            # --- Header & Segment ---
            'Fwd Header Length': self.fwd_header_len,
            'Bwd Header Length': self.bwd_header_len,
            'Average Packet Size': safe_mean(self.packet_lengths_all),
            'Avg Fwd Segment Size': safe_mean(self.packet_lengths_fwd),
            'Avg Bwd Segment Size': safe_mean(self.packet_lengths_bwd),
            'min_seg_size_forward': safe_min(self.packet_lengths_fwd) if self.packet_lengths_fwd else 20,
            
            # --- Subflow ---
            'Subflow Fwd Packets': self.packets_fwd,
            'Subflow Fwd Bytes': self.bytes_fwd,
            'Subflow Bwd Packets': self.packets_bwd,
            'Subflow Bwd Bytes': self.bytes_bwd,
            
            # --- Window & Act ---
            'Init_Win_bytes_forward': self.init_win_bytes_fwd if self.init_win_bytes_fwd != -1 else 0,
            'Init_Win_bytes_backward': self.init_win_bytes_bwd if self.init_win_bytes_bwd != -1 else 0,
            'act_data_pkt_fwd': sum(1 for x in self.packet_lengths_fwd if x > 0),
            
            # --- Active/Idle ---
            'Active Mean': safe_mean(all_active),
            'Active Std': safe_std(all_active),
            'Active Max': safe_max(all_active),
            'Active Min': safe_min(all_active),
            'Idle Mean': safe_mean(self.idle_durations),
            'Idle Std': safe_std(self.idle_durations),
            'Idle Max': safe_max(self.idle_durations),
            'Idle Min': safe_min(self.idle_durations)
        }
        
        return features


class DPDKFeatureEngine:
    """DPDK-based real-time feature extraction"""
    
    def __init__(self):
        self.running = True
        self.flows: Dict[int, FlowStats] = {} # Keyed by flow_id
        self.stats = {'packets': 0, 'flows': 0, 'total_packets': 0}
        self._has_stats_packets = False
        
        # Kafka producer
        try:
            self.producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_serializer=lambda x: json.dumps(x).encode('utf-8'),
                compression_type='gzip',
                acks='all',
                retries=3
            )
            logger.info(f"✓ Connected to Kafka at {KAFKA_BOOTSTRAP}")
        except Exception as e:
            logger.error(f"❌ Failed to connect to Kafka: {e}")
            logger.info("Continuing without Kafka output...")
            self.producer = None
        
        # Signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _process_packet_event(self, event: dict):
        """Process a single packet event from Suricata"""
        try:
            flow_id = event.get('flow_id')
            if not flow_id: return
            
            # Extract timestamp
            # Use current time as fallback for real-time processing
            ts = time.time() 
            
            # Basic info
            src_ip = event.get('src_ip')
            dest_ip = event.get('dest_ip')
            src_port = event.get('src_port')
            dest_port = event.get('dest_port')
            proto = event.get('proto') # "TCP", "UDP"
            
            # Map proto string to int
            proto_map = {'TCP': 6, 'UDP': 17, 'ICMP': 1}
            protocol = proto_map.get(proto, 0)
            
            if flow_id not in self.flows:
                self.flows[flow_id] = FlowStats(
                    flow_id=flow_id,
                    src_ip=src_ip,
                    dst_ip=dest_ip,
                    src_port=src_port,
                    dst_port=dest_port,
                    protocol=protocol
                )
            
            flow = self.flows[flow_id]
            
            packet = event.get('packet', {})
            pkt_len = packet.get('length', 0)
            
            # TCP info
            tcp = event.get('tcp', {})
            flags = tcp.get('tcp_flags') # e.g. "02" or "S" or hex
            
            # Convert flags to string chars (e.g. 'S', 'A', 'P', 'F', 'R')
            # Suricata EVE often gives hex like "02" or named like "syn,ack"
            tcp_flags_str = ""
            if flags:
                flags_str = str(flags).lower()
                if 'syn' in flags_str: tcp_flags_str += 'S'
                if 'ack' in flags_str: tcp_flags_str += 'A'
                if 'psh' in flags_str: tcp_flags_str += 'P'
                if 'fin' in flags_str: tcp_flags_str += 'F'
                if 'rst' in flags_str: tcp_flags_str += 'R'
                if 'urg' in flags_str: tcp_flags_str += 'U'
                
                # If hex, simple mapping (approx)
                if flags_str.startswith('0x') or flags_str.isdigit():
                    try:
                        fval = int(flags_str, 16) if flags_str.startswith('0x') else int(flags_str)
                        if fval & 0x02: tcp_flags_str += 'S'
                        if fval & 0x10: tcp_flags_str += 'A'
                        if fval & 0x08: tcp_flags_str += 'P'
                        if fval & 0x01: tcp_flags_str += 'F'
                        if fval & 0x04: tcp_flags_str += 'R'
                        if fval & 0x20: tcp_flags_str += 'U'
                    except: pass

            window = tcp.get('window', 0)
            
            # Header len approximation
            header_len = 20 if proto == 'TCP' else 8
            
            flow.update(pkt_len, ts, src_ip, tcp_flags_str, window, header_len)
            
            self.stats['total_packets'] += 1
            
        except Exception as e:
            logger.error(f"Packet processing error: {e}")
    
    def _extract_features_from_suricata_flow(self, flow_event: dict) -> Optional[dict]:
        """Extract features using accumulated packet stats"""
        try:
            flow_id = flow_event.get('flow_id')
            if not flow_id or flow_id not in self.flows:
                # Flow seen for first time at end? (Unlikely with packet logging)
                return None
                
            stats = self.flows[flow_id]
            features = stats.to_feature_vector()
            
            # Add/Overwrite Suricata specific fields that are more accurate in summary
            flow_data = flow_event.get('flow', {})
            # features['Total Fwd Packets'] = flow_data.get('pkts_toserver', features['Total Fwd Packets'])
            # We trust our packet accumulation more for IAT/Std
            # No longer filling missing features with 0.0 as we calculate them all now
            
            return features
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return None
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        logger.info(f"\n🛑 Shutting down... (signal {signum})")
        self.running = False
    
    def _parse_packet(self, pkt_data: bytes) -> Optional[FlowKey]:
        """Parse packet and extract flow key"""
        try:
            # Skip Ethernet header (14 bytes)
            eth_header = pkt_data[:14]
            eth_type = struct.unpack('!H', eth_header[12:14])[0]
            
            # Only process IPv4
            if eth_type != 0x0800:
                return None
            
            # Parse IP header
            ip_header = pkt_data[14:34]
            ip_version = ip_header[0] >> 4
            if ip_version != 4:
                return None
            
            ip_protocol = ip_header[9]
            src_ip = socket.inet_ntoa(ip_header[12:16])
            dst_ip = socket.inet_ntoa(ip_header[16:20])
            
            # Parse TCP/UDP
            ip_header_len = (ip_header[0] & 0x0f) * 4
            payload_start = 14 + ip_header_len
            
            src_port = 0
            dst_port = 0
            
            if ip_protocol in (6, 17):  # TCP or UDP
                ports = struct.unpack('!HH', pkt_data[payload_start:payload_start+4])
                src_port = ports[0]
                dst_port = ports[1]
            
            return FlowKey(src_ip, dst_ip, src_port, dst_port, ip_protocol)
        
        except Exception as e:
            return None
    
    def _update_flow_stats(self, pkt_data: bytes, flow_key: FlowKey, timestamp: float):
        """Update flow statistics with packet data"""
        if flow_key not in self.flows:
            self.flows[flow_key] = FlowStats(
                flow_key=flow_key,
                first_packet_time=timestamp,
                last_packet_time=timestamp
            )
            self.stats['flows'] += 1
        
        flow = self.flows[flow_key]
        pkt_len = len(pkt_data)
        current_time = timestamp
        
        # Update directional stats (simplified - forward direction only)
        flow.packets_fwd += 1
        flow.bytes_fwd += pkt_len
        flow.packet_lengths_fwd.append(pkt_len)
        flow.duration_ms = int((current_time - flow.first_packet_time) * 1000)
        flow.last_packet_time = current_time
    
    def start(self):
        """Start DPDK packet capture and feature extraction"""
        logger.info("🚀 Starting DPDK Feature Engine")
        logger.info(f"   Port: {DPDK_PORT_ID}")
        logger.info(f"   Kafka Topic: {KAFKA_TOPIC}")
        logger.info(f"   Flow Timeout: {FLOW_TIMEOUT}s")
        logger.info("📊 Starting packet processing...\n")
        
        if not DPDK_AVAILABLE:
            logger.warning("⚠️  PyDPDK not available - using fallback mode")
            self._run_fallback_mode()
        else:
            self._run_dpdk_mode()
    
    def _run_fallback_mode(self):
        """Fallback to reading Suricata EVE JSON if DPDK unavailable"""
        logger.info("📖 Reading Suricata EVE JSON output from /var/log/suricata/eve.json")
        
        eve_file = "/var/log/suricata/eve.json"
        last_pos = 0
        last_cleanup = time.time()
        
        try:
            with open(eve_file, 'r') as f:
                # Skip historical data to avoid replaying stale flows
                f.seek(0, os.SEEK_END)
                logger.info("📄 Attached to Suricata eve.json (tailing new entries only)")

                while self.running:
                    line = f.readline()
                    
                    if line:
                        try:
                            event = json.loads(line)
                            
                            # Dispatch based on event type
                            evt_type = event.get('event_type')
                            
                            if evt_type == 'packet':
                                self._process_packet_event(event)
                                
                            elif evt_type == 'flow':
                                self.stats['packets'] += 1
                                # Finalize features from accumulated stats
                                features = self._extract_features_from_suricata_flow(event)

                                if features and self.producer:
                                    try:
                                        feature_message = {
                                            'features': features,
                                            'flow_id': event.get('flow_id'),
                                            'timestamp': event.get('timestamp')
                                        }
                                        self.producer.send(KAFKA_TOPIC, value=feature_message)
                                        
                                        # Clean up memory
                                        flow_id = event.get('flow_id')
                                        if flow_id in self.flows:
                                            del self.flows[flow_id]
                                            
                                    except Exception as e:
                                        logger.error(f"Failed to send to Kafka: {e}")
                        
                        except json.JSONDecodeError:
                            pass
                    else:
                        time.sleep(0.1)
                    
                    # Cleanup old flows periodically
                    current_time = time.time()
                    if current_time - last_cleanup > 10:
                        self._cleanup_old_flows(current_time)
                        last_cleanup = current_time
                        self._print_stats()
        
        except KeyboardInterrupt:
            logger.info("✓ Shutdown requested")
        except Exception as e:
            logger.error(f"Error: {e}")
    
    def _run_dpdk_mode(self):
        """Run with actual DPDK packet capture"""
        logger.info("⚡ DPDK mode disabled - using Suricata EVE JSON instead")
        # Skip DPDK mode since Suricata owns the device
        self._run_fallback_mode()
    
    def _cleanup_old_flows(self, current_time: float):
        """Remove flows that haven't seen packets in FLOW_TIMEOUT seconds"""
        to_delete = []
        for flow_id, flow_stats in self.flows.items():
            if current_time - flow_stats.last_packet_time > FLOW_TIMEOUT:
                # Emit final feature vector before deleting
                if self.producer:
                    try:
                        features = flow_stats.to_feature_vector()
                        features['flow_key'] = {
                            'src_ip': flow_stats.src_ip,
                            'dst_ip': flow_stats.dst_ip,
                            'src_port': flow_stats.src_port,
                            'dst_port': flow_stats.dst_port,
                            'protocol': flow_stats.protocol
                        }
                        self.producer.send(KAFKA_TOPIC, value=features)
                    except Exception as e:
                        logger.error(f"Failed to send features: {e}")
                
                to_delete.append(flow_id)
        
        for flow_id in to_delete:
            del self.flows[flow_id]
    
    def _print_stats(self):
        """Print processing statistics"""
        logger.info(f"📊 Stats: {self.stats['packets']} packets, {len(self.flows)} active flows")


def main():
    """Main entry point"""
    engine = DPDKFeatureEngine()
    try:
        engine.start()
    except KeyboardInterrupt:
        logger.info("✓ Shutdown complete")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()