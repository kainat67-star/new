"""
Port Scanner Module

Async TCP port scanner with banner grabbing capabilities.
Uses asyncio and socket for concurrent port scanning.
"""

import asyncio
import socket
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional


async def scan_port(host: str, port: int, timeout: float) -> Dict:
    """
    Scan a single port and attempt banner grab.
    
    Args:
        host: Target hostname or IP address
        port: Port number to scan
        timeout: Connection timeout in seconds
        
    Returns:
        dict with keys: port, open (bool), banner (str or None), latency_ms (float)
    """
    start_time = time.time()
    result = {
        "port": port,
        "open": False,
        "banner": None,
        "latency_ms": 0.0
    }
    
    try:
        # Create socket and set timeout
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # Attempt connection in executor to make it async
        loop = asyncio.get_event_loop()
        try:
            await asyncio.wait_for(
                loop.run_in_executor(None, sock.connect, (host, port)),
                timeout=timeout
            )
            
            # Connection successful - port is open
            result["open"] = True
            elapsed = (time.time() - start_time) * 1000
            result["latency_ms"] = round(elapsed, 2)
            
            # Attempt banner grab
            try:
                # Send minimal probe
                sock.send(b'\r\n')
                # Receive up to 512 bytes
                banner_data = await asyncio.wait_for(
                    loop.run_in_executor(None, sock.recv, 512),
                    timeout=0.5
                )
                if banner_data:
                    # Decode safely, replacing errors
                    banner = banner_data.decode('utf-8', errors='replace').strip()
                    # Limit banner length
                    if len(banner) > 200:
                        banner = banner[:200] + "..."
                    result["banner"] = banner
            except (socket.timeout, asyncio.TimeoutError, Exception):
                # Banner grab failed, but port is still open
                pass
            
        except (socket.timeout, asyncio.TimeoutError, ConnectionRefusedError, OSError):
            # Port is closed or unreachable
            pass
        finally:
            sock.close()
            
    except Exception as e:
        # Any other error - port considered closed
        pass
    
    if not result["open"]:
        elapsed = (time.time() - start_time) * 1000
        result["latency_ms"] = round(elapsed, 2)
    
    return result


async def scan_host(
    host: str,
    ports: List[int],
    timeout: float = 1.0,
    concurrency: int = 50,
    dry_run: bool = False,
    reg: str = None
) -> Dict:
    """
    Scan multiple ports on a host with concurrency control.
    
    Args:
        host: Target hostname or IP address
        ports: List of port numbers to scan
        timeout: Connection timeout in seconds (bounded 0.2-5.0)
        concurrency: Maximum concurrent connections (max 200)
        dry_run: If True, return simulated results without scanning
        reg: Registration number for logging
        
    Returns:
        dict with keys: host, ts (ISO timestamp), results (list of port scan results)
    """
    # Validate and bound timeout
    timeout = max(0.2, min(5.0, timeout))
    
    # Validate and bound concurrency
    concurrency = max(1, min(200, concurrency))
    
    # Validate ports
    valid_ports = []
    for port in ports:
        if isinstance(port, int) and 1 <= port <= 65535:
            valid_ports.append(port)
    
    if not valid_ports:
        return {
            "host": host,
            "ts": datetime.now(timezone.utc).isoformat(),
            "results": []
        }
    
    # Dry run mode - return simulated results
    if dry_run:
        simulated_results = []
        for port in valid_ports[:10]:  # Limit to 10 ports in dry run
            simulated_results.append({
                "port": port,
                "open": port in [22, 80, 5000],  # Simulate some open ports
                "banner": f"Simulated banner for port {port}" if port in [22, 80] else None,
                "latency_ms": round(10.0 + port * 0.1, 2)
            })
        return {
            "host": host,
            "ts": datetime.now(timezone.utc).isoformat(),
            "results": simulated_results
        }
    
    # Real scan - use semaphore to limit concurrency
    semaphore = asyncio.Semaphore(concurrency)
    
    async def scan_with_limit(port):
        async with semaphore:
            return await scan_port(host, port, timeout)
    
    # Create tasks for all ports
    tasks = [scan_with_limit(port) for port in valid_ports]
    
    # Run all scans concurrently
    results = await asyncio.gather(*tasks)
    
    return {
        "host": host,
        "ts": datetime.now(timezone.utc).isoformat(),
        "results": results
    }


def save_results(data: Dict, reg: str, prefix: str = 'scan') -> Dict[str, str]:
    """
    Save scan results to JSON and HTML files.
    
    Args:
        data: Scan results dictionary
        reg: Registration number for filename
        prefix: Filename prefix (default: 'scan')
        
    Returns:
        dict with keys: json_path, html_path (relative paths)
    """
    # Ensure outputs directory exists
    outputs_dir = Path('outputs')
    outputs_dir.mkdir(exist_ok=True)
    
    host = data.get('host', 'unknown').replace('.', '_').replace(':', '_')
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    
    # Generate filenames
    json_filename = f"{prefix}_{reg}_{host}_{timestamp}.json"
    html_filename = f"{prefix}_{reg}_{host}_{timestamp}.html"
    
    json_path = outputs_dir / json_filename
    html_path = outputs_dir / html_filename
    
    # Save JSON
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    # Generate and save HTML summary
    html_content = generate_html_summary(data, reg)
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return {
        "json_path": f"outputs/{json_filename}",
        "html_path": f"outputs/{html_filename}"
    }


def generate_html_summary(data: Dict, reg: str) -> str:
    """
    Generate HTML summary table of scan results.
    
    Args:
        data: Scan results dictionary
        reg: Registration number
        
    Returns:
        HTML string
    """
    host = data.get('host', 'Unknown')
    ts = data.get('ts', 'Unknown')
    results = data.get('results', [])
    
    # Count open ports
    open_count = sum(1 for r in results if r.get('open', False))
    total_count = len(results)
    
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Port Scan Results - {host}</title>
    <style>
        body {{
            font-family: 'Courier New', monospace;
            background: #02040a;
            color: #e0e0e0;
            padding: 20px;
            margin: 0;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: #050a14;
            border: 2px solid #00ffff;
            border-radius: 8px;
            padding: 30px;
            box-shadow: 0 0 20px rgba(0, 255, 255, 0.3);
        }}
        h1 {{
            color: #00ffff;
            text-shadow: 0 0 10px #00ffff;
            margin-top: 0;
        }}
        .info {{
            margin: 20px 0;
            padding: 15px;
            background: rgba(0, 255, 255, 0.05);
            border-left: 3px solid #00ffff;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th {{
            background: #0a1520;
            color: #00ffff;
            padding: 12px;
            text-align: left;
            border: 1px solid #00ffff;
        }}
        td {{
            padding: 10px;
            border: 1px solid rgba(0, 255, 255, 0.3);
        }}
        tr:nth-child(even) {{
            background: rgba(0, 255, 255, 0.02);
        }}
        .open {{
            color: #39ff14;
            font-weight: bold;
        }}
        .closed {{
            color: #ff4444;
        }}
        .banner {{
            font-size: 0.9em;
            color: #a0a0a0;
            max-width: 400px;
            overflow: hidden;
            text-overflow: ellipsis;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Port Scan Results</h1>
        <div class="info">
            <strong>Target:</strong> {host}<br>
            <strong>Registration:</strong> {reg}<br>
            <strong>Timestamp:</strong> {ts}<br>
            <strong>Open Ports:</strong> {open_count} / {total_count}
        </div>
        <table>
            <thead>
                <tr>
                    <th>Port</th>
                    <th>Status</th>
                    <th>Latency (ms)</th>
                    <th>Banner</th>
                </tr>
            </thead>
            <tbody>
"""
    
    # Sort results by port number
    sorted_results = sorted(results, key=lambda x: x.get('port', 0))
    
    for result in sorted_results:
        port = result.get('port', 'N/A')
        is_open = result.get('open', False)
        latency = result.get('latency_ms', 0.0)
        banner = result.get('banner', '')
        
        status_class = 'open' if is_open else 'closed'
        status_text = 'OPEN' if is_open else 'CLOSED'
        
        html += f"""                <tr>
                    <td>{port}</td>
                    <td class="{status_class}">{status_text}</td>
                    <td>{latency}</td>
                    <td class="banner">{banner if banner else '-'}</td>
                </tr>
"""
    
    html += """            </tbody>
        </table>
    </div>
</body>
</html>"""
    
    return html


# Legacy class for compatibility
class PortScanner:
    def run(self):
        return {"status": "Port scanner module initialized"}
