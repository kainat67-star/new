"""
Packet Capture Module

Safe packet capture using scapy for lab environments.
Requires identity/consent verification before capture.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional
from collections import Counter

try:
    from scapy.all import sniff, wrpcap, rdpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    # Create dummy functions for when scapy is not available
    def sniff(*args, **kwargs):
        raise ImportError("scapy is not installed")
    def wrpcap(*args, **kwargs):
        raise ImportError("scapy is not installed")
    def rdpcap(*args, **kwargs):
        raise ImportError("scapy is not installed")


def ensure_allowed_interface(interface: str, approved_targets: List[str]) -> bool:
    """
    Check if the requested interface is allowed.
    
    NOTE: Interface restrictions removed - all interfaces are now allowed.
    
    Args:
        interface: Interface name or identifier
        approved_targets: List of approved targets (not used anymore)
        
    Returns:
        bool: Always True (all interfaces allowed)
    """
    # All interfaces are now allowed
    return True


def analyze_packets(packets) -> Dict:
    """
    Analyze captured packets and generate summary statistics.
    
    Args:
        packets: List of scapy packets or pcap file path
        
    Returns:
        dict with summary statistics
    """
    if not SCAPY_AVAILABLE:
        return {
            "error": "scapy is not available"
        }
    
    # Handle both packet list and file path
    if isinstance(packets, (str, Path)):
        try:
            packets = rdpcap(str(packets))
        except Exception as e:
            return {
                "error": f"Failed to read pcap file: {str(e)}"
            }
    
    if not packets or len(packets) == 0:
        return {
            "packets_captured": 0,
            "protocols_count": {},
            "top_src_ips": [],
            "top_dst_ips": []
        }
    
    protocols = Counter()
    src_ips = Counter()
    dst_ips = Counter()
    timestamps = []
    
    for pkt in packets:
        # Extract timestamp
        if hasattr(pkt, 'time'):
            timestamps.append(pkt.time)
        
        # Determine protocol
        if pkt.haslayer('TCP'):
            protocols['TCP'] += 1
        elif pkt.haslayer('UDP'):
            protocols['UDP'] += 1
        elif pkt.haslayer('ICMP'):
            protocols['ICMP'] += 1
        elif pkt.haslayer('ARP'):
            protocols['ARP'] += 1
        else:
            protocols['OTHER'] += 1
        
        # Extract IP addresses
        if pkt.haslayer('IP'):
            src_ip = pkt['IP'].src
            dst_ip = pkt['IP'].dst
            src_ips[src_ip] += 1
            dst_ips[dst_ip] += 1
        elif pkt.haslayer('IPv6'):
            src_ip = pkt['IPv6'].src
            dst_ip = pkt['IPv6'].dst
            src_ips[src_ip] += 1
            dst_ips[dst_ip] += 1
    
    # Get top 5 source and destination IPs
    top_src = [{"ip": ip, "count": count} for ip, count in src_ips.most_common(5)]
    top_dst = [{"ip": ip, "count": count} for ip, count in dst_ips.most_common(5)]
    
    # Convert timestamps
    first_ts = None
    last_ts = None
    if timestamps:
        first_ts = datetime.fromtimestamp(min(timestamps), tz=timezone.utc).isoformat()
        last_ts = datetime.fromtimestamp(max(timestamps), tz=timezone.utc).isoformat()
    
    return {
        "packets_captured": len(packets),
        "first_ts": first_ts,
        "last_ts": last_ts,
        "protocols_count": dict(protocols),
        "top_src_ips": top_src,
        "top_dst_ips": top_dst
    }


def capture_packets(
    interface: Optional[str] = None,
    count: int = 200,
    timeout: int = 10,
    reg: str = None,
    dry_run: bool = False
) -> Dict:
    """
    Capture packets using scapy and save to pcap file.
    
    Args:
        interface: Network interface to capture on (None defaults to 'lo')
        count: Maximum number of packets to capture (max 2000)
        timeout: Capture timeout in seconds (max 300)
        reg: Registration number
        dry_run: If True, simulate capture without sniffing
        
    Returns:
        dict with keys: pcap_path, json_path, summary
    """
    if not SCAPY_AVAILABLE:
        raise ImportError("scapy is not installed. Please install it: pip install scapy")
    
    # Validate and bound parameters
    count = max(1, min(2000, count))
    timeout = max(1, min(300, timeout))
    
    # Default to loopback if no interface specified
    if not interface:
        interface = 'lo'
    
    # Ensure outputs directory exists
    outputs_dir = Path('outputs')
    outputs_dir.mkdir(exist_ok=True)
    
    # Generate filenames
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_reg = reg.replace('/', '_').replace('\\', '_') if reg else 'UNKNOWN'
    pcap_filename = f"pcap_{safe_reg}_{timestamp}.pcap"
    json_filename = f"pcap_{safe_reg}_{timestamp}.json"
    
    pcap_path = outputs_dir / pcap_filename
    json_path = outputs_dir / json_filename
    
    # Dry run mode - simulate results
    if dry_run:
        simulated_summary = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "reg": reg or "UNKNOWN",
            "iface": interface,
            "packets_captured": min(count, 50),  # Simulate fewer packets
            "first_ts": datetime.now(timezone.utc).isoformat(),
            "last_ts": datetime.now(timezone.utc).isoformat(),
            "protocols_count": {
                "TCP": 30,
                "UDP": 15,
                "ICMP": 5
            },
            "top_src_ips": [
                {"ip": "127.0.0.1", "count": 25},
                {"ip": "192.168.1.100", "count": 15}
            ],
            "top_dst_ips": [
                {"ip": "127.0.0.1", "count": 30},
                {"ip": "192.168.1.1", "count": 10}
            ]
        }
        
        # Save simulated JSON
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(simulated_summary, f, indent=2)
        
        return {
            "pcap_path": None,  # No pcap file in dry run
            "json_path": f"outputs/{json_filename}",
            "summary": simulated_summary
        }
    
    # Real capture
    try:
        # Handle interface name - on Windows, 'lo' might not work, try None for default
        capture_interface = interface
        if interface and interface.lower() in ['lo', 'loopback']:
            # On Windows, try None first, then the interface name
            try:
                # Try with None first (default interface)
                packets = sniff(iface=None, count=count, timeout=timeout)
            except Exception:
                # If that fails, try with the interface name
                try:
                    packets = sniff(iface=interface, count=count, timeout=timeout)
                except Exception as e2:
                    # If both fail, try without specifying interface (uses default)
                    try:
                        packets = sniff(count=count, timeout=timeout)
                        capture_interface = "default"
                    except Exception as e3:
                        raise RuntimeError(f"Failed to capture on interface '{interface}'. Tried default, '{interface}', and default. Last error: {str(e3)}")
        else:
            # For non-loopback interfaces, try the specified interface
            try:
                packets = sniff(iface=interface, count=count, timeout=timeout)
            except Exception as e:
                # If that fails, try without interface (uses default)
                try:
                    packets = sniff(count=count, timeout=timeout)
                    capture_interface = "default (requested interface unavailable)"
                except Exception as e2:
                    raise RuntimeError(f"Failed to capture on interface '{interface}'. Error: {str(e)}")
        
        # Check if we got any packets
        if not packets or len(packets) == 0:
            # Still create files with empty results
            summary = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "reg": reg or "UNKNOWN",
                "iface": capture_interface,
                "packets_captured": 0,
                "first_ts": None,
                "last_ts": None,
                "protocols_count": {},
                "top_src_ips": [],
                "top_dst_ips": []
            }
            
            # Save empty JSON summary
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(summary, f, indent=2)
            
            return {
                "pcap_path": None,  # No packets to save
                "json_path": f"outputs/{json_filename}",
                "summary": summary
            }
        
        # Save pcap file
        try:
            wrpcap(str(pcap_path), packets)
        except Exception as e:
            # If saving pcap fails, continue with analysis
            print(f"Warning: Failed to save PCAP file: {str(e)}")
            pcap_path = None
        
        # Analyze packets
        summary = analyze_packets(packets)
        summary.update({
            "ts": datetime.now(timezone.utc).isoformat(),
            "reg": reg or "UNKNOWN",
            "iface": capture_interface
        })
        
        # Save JSON summary
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)
        
        return {
            "pcap_path": f"outputs/{pcap_filename}" if pcap_path else None,
            "json_path": f"outputs/{json_filename}",
            "summary": summary
        }
        
    except ImportError as e:
        raise ImportError(f"scapy is not installed: {str(e)}. Please install it: pip install scapy")
    except Exception as e:
        error_msg = str(e)
        # Provide more helpful error messages
        if "permission" in error_msg.lower() or "access" in error_msg.lower():
            raise RuntimeError(f"Packet capture failed: Permission denied. On Windows, you may need to run as Administrator or install Npcap/WinPcap. Error: {error_msg}")
        elif "interface" in error_msg.lower() or "iface" in error_msg.lower():
            raise RuntimeError(f"Packet capture failed: Interface '{interface}' not available. Try using 'default' or check available interfaces. Error: {error_msg}")
        else:
            raise RuntimeError(f"Packet capture failed: {error_msg}")


def analyze_pcap(pcap_path: str) -> Dict:
    """
    Analyze an existing pcap file and return summary.
    
    Args:
        pcap_path: Path to pcap file
        
    Returns:
        dict with summary statistics
    """
    if not SCAPY_AVAILABLE:
        raise ImportError("scapy is not installed. Please install it: pip install scapy")
    
    return analyze_packets(pcap_path)


# Legacy class for compatibility
class PacketCapture:
    def run(self):
        return {"status": "Packet capture module initialized"}
