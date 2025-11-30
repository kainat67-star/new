"""
Stress Test / Load Test Module

Safe, throttled load testing with auto-throttling capabilities.
Uses asyncio and aiohttp for concurrent HTTP requests.
"""

import asyncio
import aiohttp
import json
import time
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional
from collections import deque
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt


async def make_request(session: aiohttp.ClientSession, url: str, timeout: float) -> Dict:
    """
    Make a single HTTP GET request and record metrics.
    
    Args:
        session: aiohttp ClientSession
        url: Target URL
        timeout: Request timeout in seconds
        
    Returns:
        dict with keys: start_ts, latency_ms, status, error_msg
    """
    start_time = time.time()
    start_ts = datetime.now(timezone.utc).isoformat()
    
    result = {
        "start_ts": start_ts,
        "latency_ms": 0.0,
        "status": "error",
        "error_msg": None
    }
    
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as response:
            latency_ms = (time.time() - start_time) * 1000
            result["latency_ms"] = round(latency_ms, 2)
            result["status"] = response.status
            result["error_msg"] = None
    except asyncio.TimeoutError:
        latency_ms = (time.time() - start_time) * 1000
        result["latency_ms"] = round(latency_ms, 2)
        result["status"] = "error"
        result["error_msg"] = "Timeout"
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        result["latency_ms"] = round(latency_ms, 2)
        result["status"] = "error"
        result["error_msg"] = str(e)[:100]  # Limit error message length
    
    return result


async def client_worker(
    session: aiohttp.ClientSession,
    url: str,
    requests_count: int,
    timeout: float,
    semaphore: asyncio.Semaphore
) -> List[Dict]:
    """
    Worker function that makes multiple requests for a single client.
    
    Args:
        session: aiohttp ClientSession
        url: Target URL
        requests_count: Number of requests to make
        timeout: Request timeout
        semaphore: Semaphore for concurrency control
        
    Returns:
        list of request result dictionaries
    """
    results = []
    for _ in range(requests_count):
        async with semaphore:
            result = await make_request(session, url, timeout)
            results.append(result)
    return results


async def run_load(
    url: str,
    clients: int = 50,
    requests_per_client: int = 1,
    timeout: float = 5.0,
    dry_run: bool = False,
    reg: str = None
) -> Dict:
    """
    Run load test with auto-throttling during execution.
    
    Args:
        url: Target URL to test
        clients: Number of concurrent clients (1-200)
        requests_per_client: Number of requests per client (default 1)
        timeout: Request timeout in seconds (0.5-10.0)
        dry_run: If True, simulate results without network calls
        reg: Registration number
        
    Returns:
        dict with keys: url, ts, reg, records, summary, throttled_events
    """
    # Validate and bound parameters
    clients = max(1, min(200, clients))
    requests_per_client = max(1, requests_per_client)
    timeout = max(0.5, min(10.0, timeout))
    
    total_requests = clients * requests_per_client
    
    # Dry run mode - simulate results
    if dry_run:
        simulated_records = []
        for i in range(total_requests):
            simulated_records.append({
                "start_ts": datetime.now(timezone.utc).isoformat(),
                "latency_ms": round(50.0 + (i % 100) * 2.0, 2),
                "status": 200 if i % 10 != 0 else 500,
                "error_msg": None if i % 10 != 0 else "Simulated error"
            })
        
        summary = summarize_stats(simulated_records)
        return {
            "url": url,
            "ts": datetime.now(timezone.utc).isoformat(),
            "reg": reg or "UNKNOWN",
            "dry_run": True,
            "clients": clients,
            "requests_per_client": requests_per_client,
            "records": simulated_records,
            "summary": summary,
            "throttled_events": []
        }
    
    # Real load test with auto-throttling
    records = []
    throttled_events = []
    current_concurrency = clients
    
    # Process in batches to enable dynamic throttling
    batch_size = min(50, clients)  # Process clients in batches
    remaining_clients = clients
    
    # Create aiohttp session
    connector = aiohttp.TCPConnector(limit=200, limit_per_host=200)
    
    async with aiohttp.ClientSession(connector=connector) as session:
        while remaining_clients > 0:
            # Determine batch size (may be reduced by throttling)
            current_batch = min(batch_size, remaining_clients)
            semaphore = asyncio.Semaphore(current_concurrency)
            
            # Create tasks for current batch
            tasks = []
            for _ in range(current_batch):
                task = client_worker(session, url, requests_per_client, timeout, semaphore)
                tasks.append(task)
            
            # Execute batch
            batch_results = await asyncio.gather(*tasks)
            
            # Collect results
            for client_results in batch_results:
                records.extend(client_results)
            
            remaining_clients -= current_batch
            
            # Check throttling conditions (every batch or if we have enough data)
            if len(records) >= 20:  # Need at least 20 requests to evaluate
                recent_records = records[-50:]  # Last 50 requests
                recent_latencies = [r["latency_ms"] for r in recent_records if r.get("status") != "error"]
                recent_errors = sum(1 for r in recent_records if r.get("status") == "error")
                
                if recent_latencies:
                    avg_latency = statistics.mean(recent_latencies)
                    error_rate = recent_errors / len(recent_records) if recent_records else 0
                    
                    # Auto-throttle if thresholds exceeded
                    if (avg_latency > 2000 or error_rate > 0.1) and current_concurrency > 1:
                        new_concurrency = max(1, current_concurrency // 2)
                        
                        throttled_events.append({
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "reason": f"avg_latency={avg_latency:.2f}ms" if avg_latency > 2000 else f"error_rate={error_rate:.2%}",
                            "concurrency_before": current_concurrency,
                            "concurrency_after": new_concurrency,
                            "completed_at": len(records)
                        })
                        
                        current_concurrency = new_concurrency
                        batch_size = min(batch_size, current_concurrency)  # Reduce batch size too
    
    # Generate summary statistics
    summary = summarize_stats(records)
    
    return {
        "url": url,
        "ts": datetime.now(timezone.utc).isoformat(),
        "reg": reg or "UNKNOWN",
        "dry_run": False,
        "clients": clients,
        "requests_per_client": requests_per_client,
        "records": records,
        "summary": summary,
        "throttled_events": throttled_events
    }


def summarize_stats(records: List[Dict]) -> Dict:
    """
    Compute summary statistics from request records.
    
    Args:
        records: List of request result dictionaries
        
    Returns:
        dict with keys: total, success, errors, avg_latency_ms, p50_ms, p95_ms, status_counts
    """
    if not records:
        return {
            "total": 0,
            "success": 0,
            "errors": 0,
            "avg_latency_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "status_counts": {}
        }
    
    total = len(records)
    errors = sum(1 for r in records if r.get("status") == "error")
    success = total - errors
    
    # Extract latencies (only successful requests)
    latencies = [r["latency_ms"] for r in records if r.get("status") != "error"]
    
    avg_latency = statistics.mean(latencies) if latencies else 0.0
    
    # Calculate percentiles
    if latencies:
        sorted_latencies = sorted(latencies)
        p50 = sorted_latencies[len(sorted_latencies) // 2]
        p95_idx = int(len(sorted_latencies) * 0.95)
        p95 = sorted_latencies[min(p95_idx, len(sorted_latencies) - 1)]
    else:
        p50 = 0.0
        p95 = 0.0
    
    # Count status codes
    status_counts = {}
    for r in records:
        status = r.get("status", "error")
        status_counts[status] = status_counts.get(status, 0) + 1
    
    return {
        "total": total,
        "success": success,
        "errors": errors,
        "avg_latency_ms": round(avg_latency, 2),
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
        "status_counts": status_counts
    }


def save_results(data: Dict, reg: str) -> Dict[str, str]:
    """
    Save load test results to JSON and generate latency plot PNG.
    
    Args:
        data: Results dictionary
        reg: Registration number
        
    Returns:
        dict with keys: json (path), png (path)
    """
    # Ensure outputs directory exists
    outputs_dir = Path('outputs')
    outputs_dir.mkdir(exist_ok=True)
    
    # Generate safe filename with timestamp
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_reg = reg.replace('/', '_').replace('\\', '_') if reg else 'UNKNOWN'
    json_filename = f"stress_{safe_reg}_{timestamp}.json"
    png_filename = f"stress_{safe_reg}_{timestamp}.png"
    
    json_path = outputs_dir / json_filename
    png_path = outputs_dir / png_filename
    
    # Save JSON
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    # Generate latency plot
    records = data.get('records', [])
    if records:
        # Extract latencies and request indices
        latencies = [r.get('latency_ms', 0.0) for r in records]
        request_indices = list(range(1, len(latencies) + 1))
        
        # Create plot with dark theme
        plt.figure(figsize=(12, 6), facecolor='#02040a')
        ax = plt.gca()
        ax.set_facecolor('#050a14')
        
        plt.plot(request_indices, latencies, 'c-', alpha=0.7, linewidth=0.8, label='Latency')
        plt.xlabel('Request Number', fontsize=10, color='#e0e0e0')
        plt.ylabel('Latency (ms)', fontsize=10, color='#e0e0e0')
        plt.title(f'Load Test Latency Over Time - {data.get("url", "Unknown")}', 
                 fontsize=12, color='#00ffff', fontweight='bold')
        plt.grid(True, alpha=0.3, color='#00ffff')
        
        # Style axes
        ax.tick_params(colors='#e0e0e0')
        ax.spines['bottom'].set_color('#00ffff')
        ax.spines['top'].set_color('#00ffff')
        ax.spines['right'].set_color('#00ffff')
        ax.spines['left'].set_color('#00ffff')
        
        # Add summary stats as text
        summary = data.get('summary', {})
        stats_text = f"Avg: {summary.get('avg_latency_ms', 0):.2f}ms | "
        stats_text += f"P50: {summary.get('p50_ms', 0):.2f}ms | "
        stats_text += f"P95: {summary.get('p95_ms', 0):.2f}ms | "
        stats_text += f"Errors: {summary.get('errors', 0)}"
        plt.text(0.02, 0.98, stats_text, transform=ax.transAxes,
                verticalalignment='top', color='#39ff14',
                bbox=dict(boxstyle='round', facecolor='#050a14', alpha=0.8, edgecolor='#00ffff'))
        
        plt.tight_layout()
        plt.savefig(png_path, dpi=100, bbox_inches='tight', facecolor='#02040a')
        plt.close()
    
    return {
        "json": f"outputs/{json_filename}",
        "png": f"outputs/{png_filename}"
    }


# Legacy class for compatibility
class StressTest:
    def run(self):
        return {"status": "Stress test module initialized"}
