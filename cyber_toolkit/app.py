from flask import Flask, render_template, jsonify, request, send_file, session
from modules.port_scanner import PortScanner, scan_host, save_results
from modules.password_test import PasswordTest, simulate_hash_check, save_results as save_auth_results
from modules.stress_test import StressTest, run_load, save_results as save_stress_results
from modules.web_footprint import WebFootprint, probe_dirs, probe_subdomains, save_results as save_footprint_results, DIRS, SUBS
from modules.packet_capture import PacketCapture, capture_packets, ensure_allowed_interface
from modules.report_generator import ReportGenerator, create_report
import modules.identity_check as identity_check
import asyncio
import os
import tempfile
import json
from datetime import datetime, timezone
from urllib.parse import urlparse
from pathlib import Path

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Required for session support

def log_activity(tool: str, description: str, logic: str, input_data: str, output: str):
    """
    Log an activity to the session-based activity log.
    
    Args:
        tool: Name of the tool used
        description: Short explanation of what the tool does
        logic: One-line explanation of the underlying logic
        input_data: Target, IP, domain, data, etc.
        output: Results of the operation (can be summary string)
    """
    if 'activity_log' not in session:
        session['activity_log'] = []
    
    activity_entry = {
        "tool": tool,
        "description": description,
        "logic": logic,
        "input": str(input_data),
        "output": str(output),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    
    activity_log = session['activity_log']
    activity_log.append(activity_entry)
    session['activity_log'] = activity_log

def is_target_approved(target, approved_targets):
    """
    Check if target is approved by comparing hostnames.
    Allows different protocols and ports for the same host.
    
    Examples:
    - http://127.0.0.1, http://127.0.0.1:5000, http://127.0.0.1:8000
      all match if 127.0.0.1 is in approved_targets
    - http://localhost matches if localhost is in approved_targets
    """
    try:
        # Parse target URL (add http:// if no protocol)
        if not target.startswith(('http://', 'https://')):
            target = f"http://{target}"
        target_host = urlparse(target).hostname
        
        if not target_host:
            return False
        
        # Check each approved target
        for approved in approved_targets:
            # Parse approved URL (add http:// if no protocol)
            if not approved.startswith(('http://', 'https://')):
                approved = f"http://{approved}"
            approved_host = urlparse(approved).hostname
            
            if approved_host and target_host == approved_host:
                return True
        
        return False
    except Exception:
        return False

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('index.html')

@app.route('/logs')
def logs():
    return render_template('logs.html')

@app.route('/logs/download/<filename>')
def download_log(filename):
    """Download log file."""
    try:
        # Security: only allow log files
        if not filename.endswith('.log') or '..' in filename or '/' in filename:
            return jsonify({"ok": False, "error": "Invalid filename"}), 400
        
        log_path = Path('logs') / filename
        if not log_path.exists():
            return jsonify({"ok": False, "error": "Log file not found"}), 404
        
        return send_file(log_path, as_attachment=True)
    
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route('/settings')
def settings():
    return render_template('settings.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/tools')
def tools():
    return render_template('tools_overview.html')

@app.route('/api/check_identity', methods=['GET'])
def api_check_identity():
    """
    API endpoint to check identity and consent files.
    
    Query params:
        dry_run: true/false (default: false)
    """
    dry_run = request.args.get('dry_run', 'false').lower() == 'true'
    
    result = identity_check.check(
        identity_path='identity.txt',
        consent_path='consent.txt',
        dry_run=dry_run
    )
    
    # Log the check
    reg = result.get('reg', 'UNKNOWN')
    log_msg = result.get('reason', 'identity_check')
    identity_check.append_log(log_msg, reg)
    
    return jsonify(result)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """
    API endpoint to perform port scanning.
    
    JSON body:
        {
            "target": "127.0.0.1",
            "ports": [22, 80, 5000],
            "dry_run": false
        }
    """
    try:
        # Parse JSON request
        if not request.is_json:
            return jsonify({"ok": False, "error": "Content-Type must be application/json"}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({"ok": False, "error": "Invalid JSON body"}), 400
        
        target = data.get('target', '').strip()
        ports = data.get('ports', [])
        dry_run = data.get('dry_run', False)
        
        # Validate target
        if not target:
            return jsonify({"ok": False, "error": "Target is required"}), 400
        
        # Check identity and consent
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=dry_run
        )
        
        if not identity_result.get('ok'):
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {identity_result.get('reason', 'Unknown error')}"
            }), 400
        
        reg = identity_result.get('reg', 'UNKNOWN')
        consent = identity_result.get('consent', {})
        
        # Target approval check removed - can now test any target
        
        # Default ports if none provided
        if not ports or len(ports) == 0:
            ports = [22, 80, 443, 5000, 8080]
        
        # Validate ports
        valid_ports = []
        for port in ports:
            if isinstance(port, int) and 1 <= port <= 65535:
                valid_ports.append(port)
        
        if not valid_ports:
            return jsonify({"ok": False, "error": "No valid ports provided"}), 400
        
        # Perform scan
        try:
            # Run async scan
            # Try to get existing event loop, create new one if needed
            try:
                loop = asyncio.get_event_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            
            scan_result = loop.run_until_complete(
                scan_host(
                    host=target,
                    ports=valid_ports,
                    timeout=1.0,
                    concurrency=50,
                    dry_run=dry_run,
                    reg=reg
                )
            )
            
            # Defensive check: verify scan_result is not None
            if scan_result is None:
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: empty response"
                }), 500
            
            # Defensive check: verify scan_result is a dictionary
            if not isinstance(scan_result, dict):
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: invalid result format"
                }), 500
            
            # Save results
            try:
                file_paths = save_results(scan_result, reg, prefix='scan')
                if file_paths is None:
                    return jsonify({
                        "status": "error",
                        "message": "Tool failed: empty response from save_results"
                    }), 500
            except Exception as save_error:
                return jsonify({
                    "status": "error",
                    "message": f"Tool failed: error saving results - {str(save_error)}"
                }), 500
            
            # Log the scan
            try:
                log_msg = f"scan requested: {target} ports={valid_ports} dry_run={dry_run}"
                identity_check.append_log(log_msg, reg)
            except Exception:
                pass
            
            # Prepare summary (with defensive checks)
            results_list = scan_result.get('results') if scan_result else None
            if results_list is None:
                results_list = []
            elif not isinstance(results_list, list):
                results_list = []
            
            open_ports = [r for r in results_list if isinstance(r, dict) and r.get('open', False)]
            summary = {
                "host": target,
                "total_ports": len(valid_ports),
                "open_ports": len(open_ports),
                "closed_ports": len(valid_ports) - len(open_ports)
            }
            
            # Log activity - ensure output is a string, not JSON
            output_summary = f"Scanned {len(valid_ports)} ports on {target}. Found {len(open_ports)} open ports."
            # Ensure output_summary is not HTML
            if "<!doctype" in output_summary.lower() or "<html" in output_summary.lower():
                output_summary = "HTML error captured — logged as text"
            log_activity(
                tool="Port Scanner",
                description="Scans target hosts for open ports and service banners to identify exposed services",
                logic="Uses asynchronous socket connections to test port availability and retrieve service banners",
                input_data=f"Target: {target}, Ports: {valid_ports}",
                output=output_summary
            )
            
            # Get identity and consent for display
            identity = identity_check.parse_identity('identity.txt')
            consent = identity_check.parse_consent('consent.txt')
            
            return jsonify({
                "ok": True,
                "out_json": file_paths.get('json_path') if file_paths else None,
                "out_html": file_paths.get('html_path') if file_paths else None,
                "summary": summary,
                "data": scan_result,
                "identity": identity,
                "consent": consent
            }), 200
            
        except Exception as e:
            return jsonify({
                "status": "error",
                "message": f"Scan failed: {str(e)}"
            }), 500
    
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Server error: {str(e)}"
        }), 500

@app.route('/scan')
def scan():
    scanner = PortScanner()
    result = scanner.run()
    return render_template('scan.html', data=result)

@app.route('/api/auth_test', methods=['POST'])
def api_auth_test():
    """
    API endpoint to perform password assessment.
    
    Accepts JSON or multipart form:
        - passwords: list of strings or newline-separated string
        - leak_file: optional uploaded file
        - dry_run: boolean (default: true)
    """
    try:
        # Check identity and consent first
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=False
        )
        
        if not identity_result.get('ok'):
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {identity_result.get('reason', 'Unknown error')}"
            }), 400
        
        reg = identity_result.get('reg', 'UNKNOWN')
        consent = identity_result.get('consent', {})
        
        # Target approval check removed - can now test any target
        
        # Parse request data
        passwords = []
        leak_file_path = None
        dry_run = False  # Default to real assessment
        
        if request.is_json:
            # JSON request
            data = request.get_json()
            if not data:
                return jsonify({"ok": False, "error": "Invalid JSON body"}), 400
            
            # Parse passwords
            pwd_input = data.get('passwords', [])
            if isinstance(pwd_input, str):
                # Split by newlines
                passwords = [p.strip() for p in pwd_input.split('\n') if p.strip()]
            elif isinstance(pwd_input, list):
                passwords = [str(p).strip() for p in pwd_input if p]
            
            dry_run = data.get('dry_run', False)
            
        else:
            # Multipart form (for file upload)
            pwd_text = request.form.get('passwords', '')
            if pwd_text:
                passwords = [p.strip() for p in pwd_text.split('\n') if p.strip()]
            
            dry_run = request.form.get('dry_run', 'false').lower() == 'true'
            
            # Handle file upload
            if 'leak_file' in request.files:
                uploaded_file = request.files['leak_file']
                if uploaded_file.filename:
                    # Save to temporary file
                    temp_fd, temp_path = tempfile.mkstemp(suffix='.txt', prefix='leak_')
                    try:
                        uploaded_file.save(temp_path)
                        leak_file_path = temp_path
                    except Exception:
                        os.close(temp_fd)
                        return jsonify({"ok": False, "error": "Failed to save uploaded file"}), 400
        
        # Validate passwords
        if not passwords:
            if leak_file_path:
                os.unlink(leak_file_path)
            return jsonify({"ok": False, "error": "No passwords provided"}), 400
        
        # Limit password count for safety
        if len(passwords) > 1000:
            if leak_file_path:
                os.unlink(leak_file_path)
            return jsonify({"ok": False, "error": "Too many passwords (maximum 1000)"}), 400
        
        try:
            # Run password assessment
            result = simulate_hash_check(
                passwords=passwords,
                leaked_hashes_file=leak_file_path,
                dry_run=dry_run,
                reg=reg
            )
            
            # Defensive check: verify result is not None
            if result is None:
                if leak_file_path and os.path.exists(leak_file_path):
                    try:
                        os.unlink(leak_file_path)
                    except Exception:
                        pass
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: empty response"
                }), 500
            
            # Defensive check: verify result is a dictionary
            if not isinstance(result, dict):
                if leak_file_path and os.path.exists(leak_file_path):
                    try:
                        os.unlink(leak_file_path)
                    except Exception:
                        pass
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: invalid result format"
                }), 500
            
            # Save results
            try:
                out_json_path = save_auth_results(result, reg, prefix='auth')
                if out_json_path is None:
                    if leak_file_path and os.path.exists(leak_file_path):
                        try:
                            os.unlink(leak_file_path)
                        except Exception:
                            pass
                    return jsonify({
                        "status": "error",
                        "message": "Tool failed: empty response from save_auth_results"
                    }), 500
            except Exception as save_error:
                if leak_file_path and os.path.exists(leak_file_path):
                    try:
                        os.unlink(leak_file_path)
                    except Exception:
                        pass
                return jsonify({
                    "status": "error",
                    "message": f"Tool failed: error saving results - {str(save_error)}"
                }), 500
            
            # Log the assessment (with defensive checks)
            counts = result.get('counts') if result else None
            if counts is None:
                counts = {}
            elif not isinstance(counts, dict):
                counts = {}
            
            try:
                log_msg = f"auth_test run: {counts.get('total', 0)} passwords, {counts.get('weak', 0)} weak, {counts.get('in_leak', 0)} in leak, dry_run={dry_run}"
                identity_check.append_log(log_msg, reg)
            except Exception:
                pass
            
            # Clean up temporary file
            if leak_file_path and os.path.exists(leak_file_path):
                try:
                    os.unlink(leak_file_path)
                except Exception:
                    pass
            
            # Log activity - ensure output is a string, not JSON
            total = counts.get('total', 0) if counts else 0
            weak = counts.get('weak', 0) if counts else 0
            in_leak = counts.get('in_leak', 0) if counts else 0
            output_summary = f"Assessed {total} passwords. Found {weak} weak passwords, {in_leak} in leak database."
            # Ensure output_summary is not HTML
            if "<!doctype" in output_summary.lower() or "<html" in output_summary.lower():
                output_summary = "HTML error captured — logged as text"
            log_activity(
                tool="Password Strength Tester",
                description="Assesses password strength using entropy analysis, policy checks, and offline hash simulation",
                logic="Calculates entropy, checks against common patterns, and simulates hash comparison against leaked databases",
                input_data=f"{total} passwords tested",
                output=output_summary
            )
            
            # Get identity and consent for display
            identity = identity_check.parse_identity('identity.txt')
            consent = identity_check.parse_consent('consent.txt')
            
            return jsonify({
                "ok": True,
                "out_json": out_json_path,
                "summary": {
                    "total": total,
                    "weak": weak,
                    "in_leak": in_leak,
                    "dry_run": dry_run
                },
                "data": result,
                "identity": identity,
                "consent": consent
            }), 200
            
        except Exception as e:
            # Clean up on error
            if leak_file_path and os.path.exists(leak_file_path):
                try:
                    os.unlink(leak_file_path)
                except Exception:
                    pass
            return jsonify({
                "status": "error",
                "message": f"Assessment failed: {str(e)}"
            }), 500
    
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Server error: {str(e)}"
        }), 500

@app.route('/auth_test')
def auth_test():
    tester = PasswordTest()
    result = tester.run()
    return render_template('auth_test.html', data=result)

@app.route('/api/stress', methods=['POST'])
def api_stress():
    """
    API endpoint to perform load/stress testing.
    
    Accepts JSON:
        {
            "target": "http://127.0.0.1:5000/",
            "clients": 50,
            "requests_per_client": 1,
            "timeout": 5.0,
            "dry_run": false
        }
    """
    try:
        # Parse JSON request
        if not request.is_json:
            return jsonify({"ok": False, "error": "Content-Type must be application/json"}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({"ok": False, "error": "Invalid JSON body"}), 400
        
        target = data.get('target', '').strip()
        clients = data.get('clients', 50)
        requests_per_client = data.get('requests_per_client', 1)
        timeout = data.get('timeout', 5.0)
        dry_run = data.get('dry_run', False)
        
        # Validate target
        if not target:
            return jsonify({"ok": False, "error": "Target URL is required"}), 400
        
        # Validate clients (must be <= 200)
        if not isinstance(clients, int) or clients < 1:
            return jsonify({"ok": False, "error": "clients must be an integer >= 1"}), 400
        if clients > 200:
            return jsonify({"ok": False, "error": "clients cannot exceed 200 (safety limit)"}), 400
        
        # Validate requests_per_client
        if not isinstance(requests_per_client, int) or requests_per_client < 1:
            return jsonify({"ok": False, "error": "requests_per_client must be an integer >= 1"}), 400
        
        # Validate timeout
        if not isinstance(timeout, (int, float)) or timeout < 0.5 or timeout > 10.0:
            return jsonify({"ok": False, "error": "timeout must be between 0.5 and 10.0 seconds"}), 400
        
        # Check identity and consent
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=dry_run
        )
        
        if not identity_result.get('ok'):
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {identity_result.get('reason', 'Unknown error')}"
            }), 400
        
        reg = identity_result.get('reg', 'UNKNOWN')
        consent = identity_result.get('consent', {})
        
        # Target approval check removed - can now test any target
        
        # Perform load test
        try:
            # Run async load test
            try:
                loop = asyncio.get_event_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            
            load_result = loop.run_until_complete(
                run_load(
                    url=target,
                    clients=clients,
                    requests_per_client=requests_per_client,
                    timeout=timeout,
                    dry_run=dry_run,
                    reg=reg
                )
            )
            
            # Defensive check: verify load_result is not None
            if load_result is None:
                error_msg = "Load test failed: empty response from load tester"
                identity_check.append_log(f"stress run error: {error_msg}", reg)
                return jsonify({
                    "ok": False,
                    "status": "error",
                    "message": error_msg
                }), 500
            
            # Defensive check: verify load_result is a dictionary
            if not isinstance(load_result, dict):
                error_msg = f"Load test failed: invalid response type from load tester (expected dict, got {type(load_result).__name__})"
                identity_check.append_log(f"stress run error: {error_msg}", reg)
                return jsonify({
                    "ok": False,
                    "status": "error",
                    "message": error_msg
                }), 500
            
            # Save results (with defensive check)
            try:
                file_paths = save_stress_results(load_result, reg)
                if file_paths is None:
                    error_msg = "Load test failed: empty response from save_stress_results"
                    identity_check.append_log(f"stress run error: {error_msg}", reg)
                    return jsonify({
                        "ok": False,
                        "status": "error",
                        "message": error_msg
                    }), 500
            except Exception as save_error:
                error_msg = f"Load test failed: error saving results - {str(save_error)}"
                identity_check.append_log(f"stress run error: {error_msg}", reg)
                return jsonify({
                    "ok": False,
                    "status": "error",
                    "message": error_msg
                }), 500
            
            # Defensive check: get summary safely
            summary = load_result.get('summary') if load_result else None
            if summary is None:
                summary = {}
            elif not isinstance(summary, dict):
                summary = {}
            
            # Log the test (with defensive checks)
            try:
                total = summary.get('total', 0) if summary else 0
                errors = summary.get('errors', 0) if summary else 0
                avg_latency = summary.get('avg_latency_ms', 0) if summary else 0
                log_msg = f"stress run target={target} clients={clients} requests_per_client={requests_per_client} dry_run={dry_run} total={total} errors={errors} avg_latency={avg_latency:.2f}ms"
                identity_check.append_log(log_msg, reg)
            except Exception as log_error:
                # Log the logging error but don't fail the request
                identity_check.append_log(f"stress run warning: failed to log - {str(log_error)}", reg)
            
            # Defensive check: get throttled_events safely
            throttled_events = load_result.get('throttled_events') if load_result else None
            if throttled_events is None:
                throttled_events = []
            elif not isinstance(throttled_events, list):
                throttled_events = []
            
            # Log activity - ensure output is a string, not JSON
            total = summary.get('total', 0) if summary else 0
            errors = summary.get('errors', 0) if summary else 0
            avg_latency = summary.get('avg_latency_ms', 0) if summary else 0
            output_summary = f"Load test completed: {total} requests, {errors} errors, avg latency {avg_latency:.2f}ms"
            # Ensure output_summary is not HTML
            if "<!doctype" in output_summary.lower() or "<html" in output_summary.lower():
                output_summary = "HTML error captured — logged as text"
            log_activity(
                tool="DOS / Load Tester",
                description="Performs ethical load testing with auto-throttling to measure server resilience",
                logic="Uses asynchronous HTTP clients to send concurrent requests and measures response times and status codes",
                input_data=f"Target: {target}, Clients: {clients}, Requests per client: {requests_per_client}",
                output=output_summary
            )
            
            # Get identity and consent for display
            identity = identity_check.parse_identity('identity.txt')
            consent = identity_check.parse_consent('consent.txt')
            
            return jsonify({
                "ok": True,
                "out_json": file_paths.get('json') if file_paths else None,
                "out_png": file_paths.get('png') if file_paths else None,
                "summary": {
                    "total": summary.get('total', 0) if summary else 0,
                    "success": summary.get('success', 0) if summary else 0,
                    "errors": summary.get('errors', 0) if summary else 0,
                    "avg_latency_ms": summary.get('avg_latency_ms', 0) if summary else 0,
                    "p50_ms": summary.get('p50_ms', 0) if summary else 0,
                    "p95_ms": summary.get('p95_ms', 0) if summary else 0,
                    "throttled_events": len(throttled_events)
                },
                "data": load_result,
                "identity": identity,
                "consent": consent
            }), 200
            
        except Exception as e:
            # Log the actual exception string
            exception_str = str(e)
            error_msg = f"Load test failed: {exception_str}"
            try:
                identity_check.append_log(f"stress run exception: {exception_str}", reg)
            except Exception as log_error:
                # If logging fails, at least try to log the logging error
                pass
            
            return jsonify({
                "ok": False,
                "status": "error",
                "message": error_msg
            }), 500
    
    except Exception as e:
        return jsonify({
            "ok": False,
            "error": f"Server error: {str(e)}"
        }), 500

@app.route('/stress')
def stress():
    stress_tester = StressTest()
    result = stress_tester.run()
    return render_template('stress.html', data=result)

@app.route('/api/footprint', methods=['POST'])
def api_footprint():
    """
    API endpoint to perform web footprint/discovery.
    
    Accepts JSON:
        {
            "target": "http://127.0.0.1:5000",
            "dirs": ["admin", "api"],
            "subs": ["dev", "api"],
            "concurrency": 10,
            "rate_delay": 0.2,
            "dry_run": false
        }
    """
    try:
        # Parse JSON request
        if not request.is_json:
            return jsonify({"ok": False, "error": "Content-Type must be application/json"}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({"ok": False, "error": "Invalid JSON body"}), 400
        
        target = data.get('target', '').strip()
        dirs = data.get('dirs', [])
        subs = data.get('subs', [])
        concurrency = data.get('concurrency', 10)
        rate_delay = data.get('rate_delay', 0.2)
        dry_run = data.get('dry_run', False)
        
        # Validate target
        if not target:
            return jsonify({"ok": False, "error": "Target URL/domain is required"}), 400
        
        # Validate concurrency (max 50)
        if not isinstance(concurrency, int) or concurrency < 1:
            return jsonify({"ok": False, "error": "concurrency must be an integer >= 1"}), 400
        if concurrency > 50:
            return jsonify({"ok": False, "error": "concurrency cannot exceed 50 (safety limit)"}), 400
        
        # Validate rate_delay (min 0.05)
        if not isinstance(rate_delay, (int, float)) or rate_delay < 0.05:
            return jsonify({"ok": False, "error": "rate_delay must be >= 0.05 seconds"}), 400
        
        # Check identity and consent
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=dry_run
        )
        
        if not identity_result.get('ok'):
            reason = identity_result.get('reason', 'Identity/Consent check failed')
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {reason}"
            }), 400
        
        reg = identity_result.get('reg', 'UNKNOWN')
        consent = identity_result.get('consent', {})
        
        # Target approval check removed - can now test any target
        
        # Parse dirs and subs (handle string input)
        if isinstance(dirs, str):
            dirs = [d.strip() for d in dirs.replace(',', '\n').split('\n') if d.strip()]
        if isinstance(subs, str):
            subs = [s.strip() for s in subs.replace(',', '\n').split('\n') if s.strip()]
        
        # Use defaults if empty
        if not dirs:
            dirs = DIRS
        if not subs:
            subs = SUBS
        
        # Limit wordlist sizes for safety
        dirs = dirs[:100]  # Max 100 dirs
        subs = subs[:50]   # Max 50 subs
        
        try:
            # Run async footprint probes
            try:
                loop = asyncio.get_event_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            
            results = {}
            
            # Probe directories if dirs provided
            if dirs:
                dir_results = loop.run_until_complete(
                    probe_dirs(
                        base_url=target,
                        paths=dirs,
                        concurrency=concurrency,
                        timeout=5.0,
                        rate_delay=rate_delay,
                        dry_run=dry_run
                    )
                )
                
                # Defensive check: verify dir_results is not None
                if dir_results is None:
                    return jsonify({
                        "status": "error",
                        "message": "Footprint failed: tool returned no data"
                    }), 500
                
                # Defensive check: verify dir_results is a dictionary
                if not isinstance(dir_results, dict):
                    return jsonify({
                        "status": "error",
                        "message": "Footprint failed: invalid response format"
                    }), 500
                
                results['directories'] = dir_results
            
            # Probe subdomains if subs provided
            if subs:
                # Extract domain from target
                parsed = urlparse(target if '://' in target else f"http://{target}")
                domain = parsed.netloc or parsed.path.split('/')[0]
                if ':' in domain:
                    domain = domain.split(':')[0]
                
                sub_results = loop.run_until_complete(
                    probe_subdomains(
                        domain=domain,
                        subdomains=subs,
                        concurrency=min(concurrency, 20),
                        timeout=3.0,
                        rate_delay=max(rate_delay, 0.3),
                        dry_run=dry_run
                    )
                )
                
                # Defensive check: verify sub_results is not None
                if sub_results is None:
                    return jsonify({
                        "status": "error",
                        "message": "Footprint failed: tool returned no data"
                    }), 500
                
                # Defensive check: verify sub_results is a dictionary
                if not isinstance(sub_results, dict):
                    return jsonify({
                        "status": "error",
                        "message": "Footprint failed: invalid response format"
                    }), 500
                
                results['subdomains'] = sub_results
            
            # Defensive check: verify results is a dictionary
            if not isinstance(results, dict):
                return jsonify({
                    "status": "error",
                    "message": "Footprint failed: invalid response format"
                }), 500
            
            # Combine results
            combined_data = {
                "target": target,
                "ts": datetime.now(timezone.utc).isoformat(),
                "reg": reg,
                "dry_run": dry_run,
                **results
            }
            
            # Defensive check: verify combined_data is a dictionary
            if not isinstance(combined_data, dict):
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: invalid result format"
                }), 500
            
            # Save results
            try:
                file_paths = save_footprint_results(combined_data, reg, prefix='footprint')
                if file_paths is None:
                    return jsonify({
                        "status": "error",
                        "message": "Tool failed: empty response from save_footprint_results"
                    }), 500
            except Exception as save_error:
                return jsonify({
                    "status": "error",
                    "message": f"Tool failed: error saving results - {str(save_error)}"
                }), 500
            
            # Calculate summary (with defensive checks)
            directories = results.get('directories') if results else None
            subdomains = results.get('subdomains') if results else None
            
            dir_found = 0
            if directories and isinstance(directories, dict):
                found_paths = directories.get('found_paths')
                if isinstance(found_paths, list):
                    dir_found = len(found_paths)
            
            sub_found = 0
            if subdomains and isinstance(subdomains, dict):
                found_subs = subdomains.get('found_subdomains')
                if isinstance(found_subs, list):
                    sub_found = len(found_subs)
            
            # Log the footprint
            try:
                log_msg = f"footprint run target={target} dirs={len(dirs)} subs={len(subs)} dry_run={dry_run} dir_found={dir_found} sub_found={sub_found}"
                identity_check.append_log(log_msg, reg)
            except Exception:
                pass
            
            # Log activity - ensure output is a string, not JSON
            output_summary = f"Web discovery completed: found {dir_found} directories and {sub_found} subdomains on {target}"
            # Ensure output_summary is not HTML
            if "<!doctype" in output_summary.lower() or "<html" in output_summary.lower():
                output_summary = "HTML error captured — logged as text"
            log_activity(
                tool="Web Discovery",
                description="Probes web targets for hidden directories and subdomains to map attack surface",
                logic="Uses asynchronous HTTP requests to test directory paths and DNS queries for subdomain enumeration",
                input_data=f"Target: {target}, Directories: {len(dirs)}, Subdomains: {len(subs)}",
                output=output_summary
            )
            
            # Get identity and consent for display
            identity = identity_check.parse_identity('identity.txt')
            consent = identity_check.parse_consent('consent.txt')
            
            return jsonify({
                "ok": True,
                "out_json": file_paths.get('json') if file_paths else None,
                "out_html": file_paths.get('html') if file_paths else None,
                "summary": {
                    "dirs_probed": len(dirs),
                    "dirs_found": dir_found,
                    "subs_probed": len(subs),
                    "subs_found": sub_found
                },
                "data": combined_data,
                "identity": identity,
                "consent": consent
            }), 200
            
        except Exception as e:
            # Return the REAL error message
            error_message = str(e) if str(e) else "Unknown exception occurred"
            return jsonify({
                "status": "error",
                "message": f"Footprint failed: {error_message}"
            }), 500
    
    except Exception as e:
        # Return the REAL error message for outer exception
        error_message = str(e) if str(e) else "Unknown server error occurred"
        return jsonify({
            "status": "error",
            "message": f"Footprint failed: {error_message}"
        }), 500

@app.route('/footprint')
def footprint():
    footprint_tool = WebFootprint()
    result = footprint_tool.run()
    return render_template('footprint.html', data=result)

@app.route('/api/pcap', methods=['POST'])
def api_pcap():
    """
    API endpoint to perform packet capture.
    
    Accepts JSON:
        {
            "interface": "lo",
            "count": 200,
            "timeout": 10,
            "dry_run": false
        }
    """
    try:
        # Parse JSON request
        if not request.is_json:
            return jsonify({"ok": False, "error": "Content-Type must be application/json"}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({"ok": False, "error": "Invalid JSON body"}), 400
        
        interface = data.get('interface', 'lo')
        count = data.get('count', 200)
        timeout = data.get('timeout', 10)
        dry_run = data.get('dry_run', False)
        
        # Validate count (max 2000)
        if not isinstance(count, int) or count < 1:
            return jsonify({"ok": False, "error": "count must be an integer >= 1"}), 400
        if count > 2000:
            return jsonify({"ok": False, "error": "count cannot exceed 2000 (safety limit)"}), 400
        
        # Validate timeout (max 300)
        if not isinstance(timeout, int) or timeout < 1:
            return jsonify({"ok": False, "error": "timeout must be an integer >= 1"}), 400
        if timeout > 300:
            return jsonify({"ok": False, "error": "timeout cannot exceed 300 seconds (safety limit)"}), 400
        
        # Check identity and consent
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=dry_run
        )
        
        if not identity_result.get('ok'):
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {identity_result.get('reason', 'Unknown error')}"
            }), 400
        
        reg = identity_result.get('reg', 'UNKNOWN')
        consent = identity_result.get('consent', {})
        
        # Interface check removed - can now use any interface
        
        # Perform packet capture
        try:
            result = capture_packets(
                interface=interface if interface else None,
                count=count,
                timeout=timeout,
                reg=reg,
                dry_run=dry_run
            )
            
            # Defensive check: verify result is not None
            if result is None:
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: empty response"
                }), 500
            
            # Defensive check: verify result is a dictionary
            if not isinstance(result, dict):
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: invalid result format"
                }), 500
            
            # Log the capture (with defensive checks)
            summary = result.get('summary') if result else None
            if summary is None:
                summary = {}
            elif not isinstance(summary, dict):
                summary = {}
            
            try:
                packets_captured = summary.get('packets_captured', 0) if summary else 0
                log_msg = f"pcap capture iface={interface} count={count} timeout={timeout} dry_run={dry_run} packets={packets_captured}"
                identity_check.append_log(log_msg, reg)
            except Exception:
                pass
            
            # Log activity - ensure output is a string, not JSON
            packets_captured = summary.get('packets_captured', 0) if summary else 0
            output_summary = f"Captured {packets_captured} packets from interface {interface or 'default'}"
            # Ensure output_summary is not HTML
            if "<!doctype" in output_summary.lower() or "<html" in output_summary.lower():
                output_summary = "HTML error captured — logged as text"
            log_activity(
                tool="Packet Capture",
                description="Captures network packets from specified interface for traffic analysis",
                logic="Uses Scapy library to capture and analyze network packets, extracting protocol and payload information",
                input_data=f"Interface: {interface or 'default'}, Count: {count}, Timeout: {timeout}s",
                output=output_summary
            )
            
            # Get identity and consent for display
            identity = identity_check.parse_identity('identity.txt')
            consent = identity_check.parse_consent('consent.txt')
            
            return jsonify({
                "ok": True,
                "out_pcap": result.get('pcap_path') if result else None,
                "out_json": result.get('json_path') if result else None,
                "summary": summary,
                "identity": identity,
                "consent": consent
            }), 200
            
        except ImportError as e:
            return jsonify({
                "status": "error",
                "message": f"Scapy is not installed: {str(e)}. Please install it: pip install scapy"
            }), 500
        except Exception as e:
            return jsonify({
                "status": "error",
                "message": f"Packet capture failed: {str(e)}"
            }), 500
    
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Server error: {str(e)}"
        }), 500

@app.route('/pcap')
def pcap():
    capture = PacketCapture()
    result = capture.run()
    return render_template('pcap.html', data=result)

@app.route('/api/report', methods=['POST'])
def api_report():
    """
    API endpoint to generate comprehensive report.
    
    Accepts JSON:
        {
            "reg": "BSFT07-020"  // Optional, uses primary reg if omitted
        }
    """
    try:
        # Parse JSON request
        if not request.is_json:
            return jsonify({"ok": False, "error": "Content-Type must be application/json"}), 400
        
        data = request.get_json()
        if not data:
            data = {}
        
        # Get registration number
        reg = data.get('reg')
        
        # Check identity and consent
        identity_result = identity_check.check(
            identity_path='identity.txt',
            consent_path='consent.txt',
            dry_run=False
        )
        
        if not identity_result.get('ok'):
            return jsonify({
                "ok": False,
                "error": f"Identity/Consent check failed: {identity_result.get('reason', 'Unknown error')}"
            }), 400
        
        # Use provided reg or get primary reg from identity
        if not reg:
            reg = identity_check.get_primary_reg(identity_result.get('identity', {}))
            if not reg or reg == 'UNKNOWN':
                return jsonify({
                    "ok": False,
                    "error": "Registration number not found in identity file"
                }), 400
        
        # Get activity log from session
        activity_log = session.get('activity_log', [])
        
        # Validate activity_log before generating report
        if not isinstance(activity_log, list):
            return jsonify({
                "status": "error",
                "message": "Report generation failed: activity_log invalid"
            }), 400
        
        # Generate report
        try:
            result = create_report(reg, activity_log)
            
            # Defensive check: verify result is not None
            if result is None:
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: empty response"
                }), 500
            
            # Defensive check: verify result is a dictionary
            if not isinstance(result, dict):
                return jsonify({
                    "status": "error",
                    "message": "Tool failed: invalid result format"
                }), 500
        except Exception as e:
            print(f"REPORT ERROR: {str(e)}")
            import traceback
            traceback.print_exc()
            return jsonify({
                "status": "error",
                "message": f"Report generation failed: {str(e)}"
            }), 500
        
        # Log report request
        try:
            identity_check.append_log(f"report requested: reg={reg}", reg)
        except Exception:
            pass
        
        # Get values safely
        summary = result.get('summary') if result else None
        if summary is None:
            summary = {}
        elif not isinstance(summary, dict):
            summary = {}
        
        # Store report paths in session for download routes
        json_path = result.get('json') if result else None
        docx_path = result.get('docx') if result else None
        pdf_path = result.get('pdf') if result else None
        
        # Verify files exist before storing in session
        if json_path and os.path.exists(json_path):
            session['last_report_json'] = json_path
            session['last_report_path'] = json_path  # Store for download route
        if docx_path and os.path.exists(docx_path):
            session['last_report_docx'] = docx_path
        if pdf_path and os.path.exists(pdf_path):
            session['last_report_pdf'] = pdf_path
        
        return jsonify({
            "ok": True,
            "out_json": json_path,
            "out_docx": docx_path,
            "out_pdf": pdf_path,
            "summary": summary
        }), 200
    
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Server error: {str(e)}"
        }), 500

@app.route('/report')
def report():
    # Report route does NOT call any tool functions
    # It only renders the template - report generation happens via /api/report
    return render_template('report.html', data={"status": "Report generator module initialized"})

@app.route('/download/report/json')
def download_report_json():
    """Download JSON report file."""
    try:
        report_path = session.get('last_report_json') or session.get('last_report_path')
        
        if not report_path:
            return jsonify({"ok": False, "error": "No JSON report available"}), 404
        
        # Safety check: verify file exists
        if not os.path.exists(report_path):
            return jsonify({"ok": False, "error": "Download failed: report file missing"}), 404
        
        return send_file(report_path, as_attachment=True, download_name=os.path.basename(report_path))
    
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route('/download/report/docx')
def download_report_docx():
    """Download DOCX report file."""
    try:
        report_path = session.get('last_report_docx')
        
        if not report_path:
            return jsonify({"ok": False, "error": "No DOCX report available"}), 404
        
        # Safety check: verify file exists
        if not os.path.exists(report_path):
            return jsonify({"ok": False, "error": "Download failed: report file missing"}), 404
        
        return send_file(report_path, as_attachment=True, download_name=os.path.basename(report_path))
    
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route('/download/report/pdf')
def download_report_pdf():
    """Download PDF report file."""
    try:
        report_path = session.get('last_report_pdf')
        
        if not report_path:
            return jsonify({"ok": False, "error": "No PDF report available"}), 404
        
        # Safety check: verify file exists
        if not os.path.exists(report_path):
            return jsonify({"ok": False, "error": "Download failed: report file missing"}), 404
        
        return send_file(report_path, as_attachment=True, download_name=os.path.basename(report_path))
    
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route('/api/dashboard_stats', methods=['GET'])
def api_dashboard_stats():
    """API endpoint to get dashboard statistics."""
    try:
        import glob
        from pathlib import Path
        
        # Check server status
        server_status = "running"
        
        # Count outputs by type
        outputs_dir = Path('outputs')
        outputs_dir.mkdir(exist_ok=True)
        
        scan_files = list(outputs_dir.glob('scan_*.json'))
        auth_files = list(outputs_dir.glob('auth_*.json'))
        stress_files = list(outputs_dir.glob('stress_*.json'))
        footprint_files = list(outputs_dir.glob('footprint_*.json'))
        pcap_files = list(outputs_dir.glob('pcap_*.json'))
        report_files = list(outputs_dir.glob('report_*.json'))
        
        # Get last scan timestamps
        def get_last_timestamp(pattern):
            files = list(outputs_dir.glob(pattern))
            if not files:
                return None
            latest = max(files, key=lambda p: p.stat().st_mtime)
            return datetime.fromtimestamp(latest.stat().st_mtime, tz=timezone.utc).isoformat()
        
        last_scan = get_last_timestamp('scan_*.json')
        last_auth = get_last_timestamp('auth_*.json')
        last_stress = get_last_timestamp('stress_*.json')
        last_footprint = get_last_timestamp('footprint_*.json')
        last_pcap = get_last_timestamp('pcap_*.json')
        
        return jsonify({
            "ok": True,
            "server_status": server_status,
            "counts": {
                "scans": len(scan_files),
                "auth_tests": len(auth_files),
                "stress_tests": len(stress_files),
                "footprints": len(footprint_files),
                "pcap_captures": len(pcap_files),
                "reports": len(report_files)
            },
            "last_timestamps": {
                "scan": last_scan,
                "auth_test": last_auth,
                "stress": last_stress,
                "footprint": last_footprint,
                "pcap": last_pcap
            }
        }), 200
    
    except Exception as e:
        return jsonify({
            "ok": False,
            "status": "error",
            "message": f"Failed to get dashboard stats: {str(e)}"
        }), 500

@app.route('/api/logs_list', methods=['GET'])
def api_logs_list():
    """API endpoint to list all log files."""
    try:
        from pathlib import Path
        import re
        
        logs_dir = Path('logs')
        logs_dir.mkdir(exist_ok=True)
        
        log_files = []
        for log_file in logs_dir.glob('actions_*.log'):
            if log_file.is_file():
                stat = log_file.stat()
                # Read first 100 characters
                try:
                    with open(log_file, 'r', encoding='utf-8') as f:
                        preview = f.read(100)
                except Exception:
                    preview = "Unable to read preview"
                
                # Extract reg from filename
                match = re.search(r'actions_([^.]+)\.log', log_file.name)
                reg = match.group(1) if match else 'UNKNOWN'
                
                log_files.append({
                    "filename": log_file.name,
                    "reg": reg,
                    "size_bytes": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    "preview": preview
                })
        
        # Sort by modified time (newest first)
        log_files.sort(key=lambda x: x['modified'], reverse=True)
        
        return jsonify({
            "ok": True,
            "logs": log_files
        }), 200
    
    except Exception as e:
        return jsonify({
            "ok": False,
            "status": "error",
            "message": f"Failed to list logs: {str(e)}"
        }), 500

@app.route('/api/logs/<filename>', methods=['GET'])
def api_log_view(filename):
    """API endpoint to view full log file."""
    try:
        from pathlib import Path
        
        # Security: only allow log files
        if not filename.endswith('.log') or '..' in filename or '/' in filename:
            return jsonify({
                "ok": False,
                "status": "error",
                "message": "Invalid filename"
            }), 400
        
        log_path = Path('logs') / filename
        if not log_path.exists():
            return jsonify({
                "ok": False,
                "status": "error",
                "message": "Log file not found"
            }), 404
        
        with open(log_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        return jsonify({
            "ok": True,
            "filename": filename,
            "content": content
        }), 200
    
    except Exception as e:
        return jsonify({
            "ok": False,
            "status": "error",
            "message": f"Failed to read log: {str(e)}"
        }), 500

@app.route('/api/settings', methods=['GET', 'POST'])
def api_settings():
    """API endpoint to get/save settings."""
    try:
        settings_path = Path('settings.json')
        
        if request.method == 'GET':
            # Load settings
            if settings_path.exists():
                with open(settings_path, 'r', encoding='utf-8') as f:
                    settings = json.load(f)
            else:
                # Default settings
                settings = {
                    "dry_run_enabled": False,
                    "notifications_enabled": True,
                    "default_target_ip": "127.0.0.1"
                }
            
            return jsonify({
                "ok": True,
                "settings": settings
            }), 200
        
        elif request.method == 'POST':
            # Save settings
            if not request.is_json:
                return jsonify({
                    "ok": False,
                    "status": "error",
                    "message": "Content-Type must be application/json"
                }), 400
            
            data = request.get_json()
            settings = data.get('settings', {})
            
            # Validate settings
            validated_settings = {
                "dry_run_enabled": bool(settings.get('dry_run_enabled', False)),
                "notifications_enabled": bool(settings.get('notifications_enabled', True)),
                "default_target_ip": str(settings.get('default_target_ip', '127.0.0.1'))
            }
            
            # Save to file
            with open(settings_path, 'w', encoding='utf-8') as f:
                json.dump(validated_settings, f, indent=2)
            
            return jsonify({
                "ok": True,
                "message": "Settings saved successfully"
            }), 200
    
    except Exception as e:
        return jsonify({
            "ok": False,
            "status": "error",
            "message": f"Settings operation failed: {str(e)}"
        }), 500

if __name__ == '__main__':
    app.run(debug=True)
