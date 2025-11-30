"""
Web Discovery / Footprint Module

Safe directory and subdomain probing for approved lab targets only.
Rate-limited, async probing with small default dictionaries.
"""

import asyncio
import aiohttp
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional
from urllib.parse import urlparse, urljoin

# Default wordlists (small, safe)
DIRS = ['admin', 'login', 'api', 'uploads', '.env', 'backup', 'config']
SUBS = ['dev', 'qa', 'staging', 'test', 'api', 'admin']


async def probe_path(
    session: aiohttp.ClientSession,
    url: str,
    timeout: float
) -> Dict:
    """
    Probe a single URL path and record response details.
    
    Args:
        session: aiohttp ClientSession
        url: Full URL to probe
        timeout: Request timeout in seconds
        
    Returns:
        dict with keys: url, status, length, latency_ms, server, found
    """
    start_time = time.time()
    result = {
        "url": url,
        "status": None,
        "length": 0,
        "latency_ms": 0.0,
        "server": None,
        "found": False
    }
    
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout), allow_redirects=False) as response:
            latency_ms = (time.time() - start_time) * 1000
            result["latency_ms"] = round(latency_ms, 2)
            result["status"] = response.status
            result["length"] = len(await response.read())
            
            # Extract server header if present
            server_header = response.headers.get('Server') or response.headers.get('server')
            if server_header:
                result["server"] = server_header[:100]  # Limit length
            
            # Consider found if status is 2xx or 3xx (not 404)
            result["found"] = 200 <= response.status < 400
            
    except asyncio.TimeoutError:
        latency_ms = (time.time() - start_time) * 1000
        result["latency_ms"] = round(latency_ms, 2)
        result["status"] = "timeout"
        result["found"] = False
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        result["latency_ms"] = round(latency_ms, 2)
        result["status"] = "error"
        result["found"] = False
    
    return result


async def probe_dirs(
    base_url: str,
    paths: List[str],
    concurrency: int = 10,
    timeout: float = 5.0,
    rate_delay: float = 0.2,
    dry_run: bool = False
) -> Dict:
    """
    Probe directory paths on a base URL.
    
    Args:
        base_url: Base URL to probe (must match approved target)
        paths: List of directory paths to probe
        concurrency: Maximum concurrent requests (max 50)
        timeout: Request timeout in seconds (0.5-10.0)
        rate_delay: Delay between requests in seconds (min 0.05)
        dry_run: If True, simulate results without network calls
        
    Returns:
        dict with keys: base_url, ts, paths_probed, found_paths, results
    """
    # Validate and bound parameters
    concurrency = max(1, min(50, concurrency))
    timeout = max(0.5, min(10.0, timeout))
    rate_delay = max(0.05, rate_delay)
    
    # Normalize base URL
    base_url = base_url.rstrip('/')
    
    # Dry run mode - simulate results
    if dry_run:
        simulated_results = []
        found_paths = []
        
        for i, path in enumerate(paths[:20]):  # Limit to 20 in dry run
            simulated_results.append({
                "url": f"{base_url}/{path}",
                "status": 200 if i % 3 == 0 else 404,
                "length": 1024 if i % 3 == 0 else 0,
                "latency_ms": round(50.0 + i * 2.0, 2),
                "server": "nginx/1.18.0" if i % 3 == 0 else None,
                "found": i % 3 == 0
            })
            if i % 3 == 0:
                found_paths.append(path)
        
        return {
            "base_url": base_url,
            "ts": datetime.now(timezone.utc).isoformat(),
            "paths_probed": len(paths),
            "found_paths": found_paths,
            "results": simulated_results
        }
    
    # Real probing
    results = []
    semaphore = asyncio.Semaphore(concurrency)
    
    async def probe_with_rate_limit(path: str):
        """Probe a path with rate limiting."""
        async with semaphore:
            url = f"{base_url}/{path}"
            result = await probe_path(session, url, timeout)
            results.append(result)
            # Rate limit delay
            await asyncio.sleep(rate_delay)
    
    # Create aiohttp session
    connector = aiohttp.TCPConnector(limit=50, limit_per_host=50)
    async with aiohttp.ClientSession(connector=connector) as session:
        # Create tasks for all paths
        tasks = [probe_with_rate_limit(path) for path in paths]
        await asyncio.gather(*tasks)
    
    # Extract found paths
    found_paths = [r["url"].replace(base_url + "/", "") for r in results if r.get("found", False)]
    
    return {
        "base_url": base_url,
        "ts": datetime.now(timezone.utc).isoformat(),
        "paths_probed": len(paths),
        "found_paths": found_paths,
        "results": results
    }


async def probe_subdomain(
    session: aiohttp.ClientSession,
    subdomain: str,
    domain: str,
    timeout: float
) -> Dict:
    """
    Probe a single subdomain by attempting HTTP(S) connection.
    
    Args:
        session: aiohttp ClientSession
        subdomain: Subdomain to probe
        domain: Base domain
        timeout: Request timeout in seconds
        
    Returns:
        dict with keys: subdomain, full_host, found, protocol, status, latency_ms, resolved_ip
    """
    full_host = f"{subdomain}.{domain}"
    result = {
        "subdomain": subdomain,
        "full_host": full_host,
        "found": False,
        "protocol": None,
        "status": None,
        "latency_ms": 0.0,
        "resolved_ip": None
    }
    
    # Try HTTPS first, then HTTP
    for protocol in ['https', 'http']:
        url = f"{protocol}://{full_host}"
        start_time = time.time()
        
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=False
            ) as response:
                latency_ms = (time.time() - start_time) * 1000
                result["latency_ms"] = round(latency_ms, 2)
                result["status"] = response.status
                result["protocol"] = protocol
                result["found"] = True
                
                # Get resolved IP from connection info
                try:
                    resolved_ip = response.connection.transport.get_extra_info('peername')
                    if resolved_ip:
                        result["resolved_ip"] = resolved_ip[0]
                except Exception:
                    pass
                
                return result  # Found, stop trying
                
        except (asyncio.TimeoutError, aiohttp.ClientError, Exception):
            # Try next protocol or mark as not found
            continue
    
    # Not found via either protocol
    result["latency_ms"] = round((time.time() - start_time) * 1000, 2) if 'start_time' in locals() else 0.0
    return result


async def probe_subdomains(
    domain: str,
    subdomains: List[str],
    concurrency: int = 20,
    timeout: float = 3.0,
    rate_delay: float = 0.3,
    dry_run: bool = False
) -> Dict:
    """
    Probe subdomains by attempting HTTP(S) connections.
    
    Args:
        domain: Base domain to probe
        subdomains: List of subdomain prefixes
        concurrency: Maximum concurrent requests (max 50)
        timeout: Request timeout in seconds (0.5-10.0)
        rate_delay: Delay between requests in seconds (min 0.05)
        dry_run: If True, simulate results without network calls
        
    Returns:
        dict with keys: domain, ts, subdomains_probed, found_subdomains, results
    """
    # Validate and bound parameters
    concurrency = max(1, min(50, concurrency))
    timeout = max(0.5, min(10.0, timeout))
    rate_delay = max(0.05, rate_delay)
    
    # Dry run mode - simulate results
    if dry_run:
        simulated_results = []
        found_subdomains = []
        
        for i, sub in enumerate(subdomains[:10]):  # Limit to 10 in dry run
            simulated_results.append({
                "subdomain": sub,
                "full_host": f"{sub}.{domain}",
                "found": i % 4 == 0,
                "protocol": "https" if i % 4 == 0 else None,
                "status": 200 if i % 4 == 0 else None,
                "latency_ms": round(100.0 + i * 5.0, 2),
                "resolved_ip": "192.168.1.100" if i % 4 == 0 else None
            })
            if i % 4 == 0:
                found_subdomains.append(sub)
        
        return {
            "domain": domain,
            "ts": datetime.now(timezone.utc).isoformat(),
            "subdomains_probed": len(subdomains),
            "found_subdomains": found_subdomains,
            "results": simulated_results
        }
    
    # Real probing
    results = []
    semaphore = asyncio.Semaphore(concurrency)
    
    async def probe_with_rate_limit(subdomain: str):
        """Probe a subdomain with rate limiting."""
        async with semaphore:
            result = await probe_subdomain(session, subdomain, domain, timeout)
            results.append(result)
            # Rate limit delay
            await asyncio.sleep(rate_delay)
    
    # Create aiohttp session
    connector = aiohttp.TCPConnector(limit=50, limit_per_host=50)
    async with aiohttp.ClientSession(connector=connector) as session:
        # Create tasks for all subdomains
        tasks = [probe_with_rate_limit(sub) for sub in subdomains]
        await asyncio.gather(*tasks)
    
    # Extract found subdomains
    found_subdomains = [r["subdomain"] for r in results if r.get("found", False)]
    
    return {
        "domain": domain,
        "ts": datetime.now(timezone.utc).isoformat(),
        "subdomains_probed": len(subdomains),
        "found_subdomains": found_subdomains,
        "results": results
    }


def save_results(data: Dict, reg: str, prefix: str = 'footprint') -> Dict[str, str]:
    """
    Save footprint results to JSON and generate HTML summary.
    
    Args:
        data: Results dictionary
        reg: Registration number
        prefix: Filename prefix (default: 'footprint')
        
    Returns:
        dict with keys: json (path), html (path)
    """
    # Ensure outputs directory exists
    outputs_dir = Path('outputs')
    outputs_dir.mkdir(exist_ok=True)
    
    # Generate safe filename with timestamp
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_reg = reg.replace('/', '_').replace('\\', '_') if reg else 'UNKNOWN'
    json_filename = f"{prefix}_{safe_reg}_{timestamp}.json"
    html_filename = f"{prefix}_{safe_reg}_{timestamp}.html"
    
    json_path = outputs_dir / json_filename
    html_path = outputs_dir / html_filename
    
    # Save JSON
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    # Generate HTML summary
    html_content = generate_html_summary(data)
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return {
        "json": f"outputs/{json_filename}",
        "html": f"outputs/{html_filename}"
    }


def generate_html_summary(data: Dict) -> str:
    """
    Generate HTML summary of footprint results.
    
    Args:
        data: Results dictionary
        
    Returns:
        HTML string
    """
    html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web Footprint Results</title>
    <style>
        body {
            font-family: 'Courier New', monospace;
            background: #02040a;
            color: #e0e0e0;
            padding: 20px;
            margin: 0;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: #050a14;
            border: 2px solid #00ffff;
            border-radius: 8px;
            padding: 30px;
            box-shadow: 0 0 20px rgba(0, 255, 255, 0.3);
        }
        h1 {
            color: #00ffff;
            text-shadow: 0 0 10px #00ffff;
            margin-top: 0;
        }
        .info {
            margin: 20px 0;
            padding: 15px;
            background: rgba(0, 255, 255, 0.05);
            border-left: 3px solid #00ffff;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th {
            background: #0a1520;
            color: #00ffff;
            padding: 12px;
            text-align: left;
            border: 1px solid #00ffff;
        }
        td {
            padding: 10px;
            border: 1px solid rgba(0, 255, 255, 0.3);
        }
        tr:nth-child(even) {
            background: rgba(0, 255, 255, 0.02);
        }
        .found {
            color: #39ff14;
            font-weight: bold;
        }
        .not-found {
            color: #ff4444;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Web Footprint Results</h1>
"""
    
    # Add directory results if present
    if 'base_url' in data:
        html += f"""
        <div class="info">
            <strong>Base URL:</strong> {data.get('base_url', 'N/A')}<br>
            <strong>Paths Probed:</strong> {data.get('paths_probed', 0)}<br>
            <strong>Found Paths:</strong> {len(data.get('found_paths', []))}
        </div>
        <h2>Directory Probe Results</h2>
        <table>
            <thead>
                <tr>
                    <th>URL</th>
                    <th>Status</th>
                    <th>Length</th>
                    <th>Latency (ms)</th>
                    <th>Server</th>
                </tr>
            </thead>
            <tbody>
"""
        for result in data.get('results', []):
            status = result.get('status', 'N/A')
            found_class = 'found' if result.get('found', False) else 'not-found'
            html += f"""
                <tr>
                    <td>{result.get('url', 'N/A')}</td>
                    <td class="{found_class}">{status}</td>
                    <td>{result.get('length', 0)}</td>
                    <td>{result.get('latency_ms', 0)}</td>
                    <td>{result.get('server', '-')}</td>
                </tr>
"""
        html += """
            </tbody>
        </table>
"""
    
    # Add subdomain results if present
    if 'domain' in data:
        html += f"""
        <div class="info">
            <strong>Domain:</strong> {data.get('domain', 'N/A')}<br>
            <strong>Subdomains Probed:</strong> {data.get('subdomains_probed', 0)}<br>
            <strong>Found Subdomains:</strong> {len(data.get('found_subdomains', []))}
        </div>
        <h2>Subdomain Probe Results</h2>
        <table>
            <thead>
                <tr>
                    <th>Subdomain</th>
                    <th>Full Host</th>
                    <th>Status</th>
                    <th>Protocol</th>
                    <th>Resolved IP</th>
                    <th>Latency (ms)</th>
                </tr>
            </thead>
            <tbody>
"""
        for result in data.get('results', []):
            found_class = 'found' if result.get('found', False) else 'not-found'
            html += f"""
                <tr>
                    <td>{result.get('subdomain', 'N/A')}</td>
                    <td>{result.get('full_host', 'N/A')}</td>
                    <td class="{found_class}">{result.get('status', '-')}</td>
                    <td>{result.get('protocol', '-')}</td>
                    <td>{result.get('resolved_ip', '-')}</td>
                    <td>{result.get('latency_ms', 0)}</td>
                </tr>
"""
        html += """
            </tbody>
        </table>
"""
    
    html += """
    </div>
</body>
</html>"""
    
    return html


# Legacy class for compatibility
class WebFootprint:
    def run(self):
        return {"status": "Web footprint module initialized"}
