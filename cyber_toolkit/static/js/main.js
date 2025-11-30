// Cyber Toolkit Main JavaScript

document.addEventListener('DOMContentLoaded', function() {
    console.log('Cyber Toolkit Dashboard loaded');
    
    // Initialize components
    initDrawer();
    initMatrixFeed();
    initHexButtons();
    initFooterButtons();
    initIdentityCheck();
    initPortScanner();
    initAuthTest();
    initStressTest();
    initFootprint();
    initPcap();
    initReport();
});

// Identity and Consent Verification
async function ensureIdentity(dry = false) {
    /**
     * Check identity and consent before allowing tool access.
     * 
     * @param {boolean} dry - If true, performs dry-run check
     * @returns {Promise<Object>} Result object with ok, reason, etc.
     */
    try {
        const response = await fetch(`/api/check_identity?dry_run=${dry}`);
        const data = await response.json();
        return data;
    } catch (error) {
        console.error('Identity check failed:', error);
        return {
            ok: false,
            reason: 'Network error: ' + error.message,
            identity: null,
            consent: null,
            reg: 'UNKNOWN'
        };
    }
}

// Navigation Guard - Intercept hex button clicks
function initHexButtons() {
    const hexButtons = document.querySelectorAll('.hex-button');
    
    hexButtons.forEach(button => {
        button.addEventListener('click', async function(e) {
            e.preventDefault(); // Prevent default navigation
            
            const buttonId = this.id;
            const href = this.getAttribute('href');
            
            console.log(`Button clicked: ${buttonId}`);
            
            // Add click animation
            this.style.transform = 'scale(0.95)';
            setTimeout(() => {
                this.style.transform = '';
            }, 150);
            
            // Check identity before navigation
            const identityResult = await ensureIdentity(false);
            
            if (!identityResult.ok) {
                alert('Identity/Consent missing: ' + identityResult.reason);
                return; // Block navigation
            }
            
            // Identity verified, proceed with navigation
            if (href) {
                window.location.href = href;
            }
        });
        
        // Add hover sound effect simulation (visual feedback)
        button.addEventListener('mouseenter', function() {
            this.style.transition = 'all 0.3s ease';
        });
    });
}

// Initialize identity check UI (dry-run button)
function initIdentityCheck() {
    // Add optional dry-run test button (for development/testing)
    // This can be triggered from browser console: ensureIdentity(true)
    window.testIdentityCheck = async function() {
        console.log('Running dry-run identity check...');
        const result = await ensureIdentity(true);
        console.log('Identity check result:', result);
        return result;
    };
    
    // Log initial identity check on page load (dry-run for testing)
    ensureIdentity(true).then(result => {
        console.log('Initial identity check (dry-run):', result);
    });
}

// Drawer Toggle Functionality
function initDrawer() {
    const navToggle = document.getElementById('navToggle');
    const sideNav = document.getElementById('sideNav');
    let isCollapsed = false;
    
    if (!navToggle || !sideNav) return;
    
    navToggle.addEventListener('click', function() {
        isCollapsed = !isCollapsed;
        if (isCollapsed) {
            sideNav.classList.add('collapsed');
        } else {
            sideNav.classList.remove('collapsed');
        }
    });
    
    // Close drawer when clicking outside on mobile
    document.addEventListener('click', function(e) {
        if (window.innerWidth <= 768) {
            if (!sideNav.contains(e.target) && !navToggle.contains(e.target)) {
                sideNav.classList.add('collapsed');
                isCollapsed = true;
            }
        }
    });
}

// Matrix-Style Live Feed Generator
function initMatrixFeed() {
    const container = document.getElementById('matrixContainer');
    if (!container) return; // Skip if container doesn't exist (module pages)
    const chars = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン';
    const codeSnippets = [
        'const scan = () => { return portStatus; }',
        'function encrypt(data) { return hash(data); }',
        'if (packet.detected) { logThreat(packet); }',
        'for (let i = 0; i < targets.length; i++) {',
        'class SecurityProtocol { validate() {} }',
        'network.scan({ ports: [80, 443, 22] });',
        'const firewall = new FirewallRule();',
        'analyzeTraffic(stream);',
        'if (vulnerability.found) { alert(); }',
        'decrypt(ciphertext, key);'
    ];
    
    let lineCount = 0;
    const maxLines = 15;
    
    function createMatrixLine() {
        const line = document.createElement('div');
        line.className = 'matrix-line';
        
        // Randomly choose between code snippet or random chars
        const useCode = Math.random() > 0.5;
        let content = '';
        
        if (useCode && codeSnippets.length > 0) {
            const snippet = codeSnippets[Math.floor(Math.random() * codeSnippets.length)];
            content = snippet;
        } else {
            // Generate random character sequence
            const length = Math.floor(Math.random() * 30) + 20;
            for (let i = 0; i < length; i++) {
                content += chars[Math.floor(Math.random() * chars.length)];
            }
        }
        
        line.textContent = content;
        line.style.left = Math.random() * 90 + '%';
        line.style.animationDuration = (Math.random() * 3 + 2) + 's';
        line.style.animationDelay = Math.random() * 2 + 's';
        
        container.appendChild(line);
        lineCount++;
        
        // Remove old lines to prevent overflow
        if (lineCount > maxLines) {
            const firstLine = container.querySelector('.matrix-line');
            if (firstLine) {
                firstLine.remove();
                lineCount--;
            }
        }
        
        // Remove line after animation completes
        setTimeout(() => {
            if (line.parentNode) {
                line.remove();
                lineCount--;
            }
        }, 5000);
    }
    
    // Create initial lines
    for (let i = 0; i < 5; i++) {
        setTimeout(() => createMatrixLine(), i * 500);
    }
    
    // Continuously generate new lines
    setInterval(createMatrixLine, 1000);
}

// Footer Button Interactions
function initFooterButtons() {
    const searchBtn = document.getElementById('searchBtn');
    const historyBtn = document.getElementById('historyBtn');
    const profileBtn = document.getElementById('profileBtn');
    const quickScanBtn = document.getElementById('quickScanBtn');
    
    if (searchBtn) {
        searchBtn.addEventListener('click', function() {
            console.log('Search clicked');
            // Future: Open search modal
            animateButton(this);
        });
    }
    
    if (historyBtn) {
        historyBtn.addEventListener('click', function() {
            console.log('History clicked');
            // Future: Navigate to history page
            animateButton(this);
        });
    }
    
    if (profileBtn) {
        profileBtn.addEventListener('click', function() {
            console.log('Profile clicked');
            // Future: Open profile menu
            animateButton(this);
        });
    }
    
    if (quickScanBtn) {
        quickScanBtn.addEventListener('click', async function() {
            console.log('Quick Scan initiated');
            
            // Check identity before quick scan
            const identityResult = await ensureIdentity(false);
            if (!identityResult.ok) {
                alert('Identity/Consent missing: ' + identityResult.reason);
                return;
            }
            
            // Future: Start quick scan process
            animateButton(this);
            
            // Visual feedback
            this.style.animation = 'pulse 0.5s ease';
            setTimeout(() => {
                this.style.animation = '';
            }, 500);
        });
    }
}

// Button Animation Helper
function animateButton(button) {
    button.style.transform = 'scale(0.9)';
    setTimeout(() => {
        button.style.transform = '';
    }, 150);
}

// Port Scanner Functions
async function runPortScan(target, ports, dry = false) {
    /**
     * Run a port scan via the API.
     * 
     * @param {string} target - Target hostname or IP
     * @param {Array<number>|string} ports - Port numbers (array or comma-separated string)
     * @param {boolean} dry - Dry run mode
     * @returns {Promise<Object>} Scan result
     */
    try {
        // Parse ports if string
        let portArray = ports;
        if (typeof ports === 'string') {
            if (ports.trim() === '') {
                portArray = []; // Empty means use defaults
            } else {
                portArray = ports.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
            }
        }
        
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const resultsArea = document.getElementById('resultsArea');
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        // Make API call
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                target: target,
                ports: portArray,
                dry_run: dry
            })
        });
        
        const data = await response.json();
        
        // Hide progress
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.reason || 'Unknown error';
            alert('Scan failed: ' + errorMsg);
            return data;
        }
        
        // Display results
        displayScanResults(data);
        return data;
        
    } catch (error) {
        console.error('Port scan error:', error);
        alert('Scan failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

// Helper function to format identity and consent for display
function formatIdentityConsent(identity, consent) {
    if (!identity && !consent) return '';
    
    // Get current timestamp
    const now = new Date();
    const timestamp = now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
    const localTimestamp = now.toLocaleString('en-US', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });
    
    let html = '<div style="margin-top: 20px; padding: 15px; background: rgba(0, 255, 255, 0.1); border: 1px solid #00ffff; border-radius: 5px;">';
    html += '<h3 style="color: #00ffff; margin-top: 0;">Identity & Consent Information</h3>';
    
    if (identity) {
        html += '<div style="margin-bottom: 15px;">';
        html += '<strong style="color: #39ff14;">Team:</strong> ' + (identity.team || 'N/A') + '<br>';
        if (identity.members && identity.members.length > 0) {
            html += '<strong style="color: #39ff14;">Members:</strong><br>';
            identity.members.forEach(member => {
                html += '&nbsp;&nbsp;• ' + (member.name || 'N/A') + ' | ' + (member.reg || 'N/A') + '<br>';
            });
        }
        html += '</div>';
    }
    
    if (consent) {
        html += '<div style="margin-bottom: 15px;">';
        if (consent.approved_by) {
            html += '<strong style="color: #39ff14;">Approved By:</strong> ' + consent.approved_by + '<br>';
        }
        if (consent.date) {
            html += '<strong style="color: #39ff14;">Date:</strong> ' + consent.date + '<br>';
        }
        if (consent.approved_targets && consent.approved_targets.length > 0) {
            html += '<strong style="color: #39ff14;">Approved Targets:</strong><br>';
            consent.approved_targets.forEach(target => {
                html += '&nbsp;&nbsp;• ' + target + '<br>';
            });
        }
        html += '</div>';
    }
    
    // Add timestamp at the bottom
    html += '<div style="margin-top: 15px; padding-top: 10px; border-top: 1px solid rgba(0, 255, 255, 0.3);">';
    html += '<strong style="color: #00ffff;">Verified At:</strong> <span style="color: #39ff14; font-family: monospace;">' + localTimestamp + '</span><br>';
    html += '<small style="color: #888;">UTC: ' + timestamp + '</small>';
    html += '</div>';
    
    html += '</div>';
    return html;
}

function displayScanResults(data) {
    /**
     * Display scan results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    const resultsJson = document.getElementById('resultsJson');
    
    if (!resultsArea) return;
    
    resultsArea.style.display = 'block';
    
    // Display summary
    if (resultsSummary && data.summary) {
        const summary = data.summary;
        let summaryHtml = `
            <div class="summary-item">
                <strong>Host:</strong> ${summary.host || 'N/A'}
            </div>
            <div class="summary-item">
                <strong>Total Ports Scanned:</strong> ${summary.total_ports || 0}
            </div>
            <div class="summary-item">
                <strong>Open Ports:</strong> <span style="color: #39ff14;">${summary.open_ports || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Closed Ports:</strong> <span style="color: #ff4444;">${summary.closed_ports || 0}</span>
            </div>
        `;
        
        // Add identity and consent
        if (data.identity || data.consent) {
            summaryHtml += formatIdentityConsent(data.identity, data.consent);
        }
        
        resultsSummary.innerHTML = summaryHtml;
    }
    
    // Display download links
    if (resultsLinks) {
        let linksHtml = '<div class="download-links">';
        if (data.out_json) {
            linksHtml += `<a href="/${data.out_json}" download class="download-link">Download JSON</a>`;
        }
        if (data.out_html) {
            linksHtml += `<a href="/${data.out_html}" target="_blank" class="download-link">View HTML Report</a>`;
        }
        linksHtml += '</div>';
        resultsLinks.innerHTML = linksHtml;
    }
    
    // Display JSON
    if (resultsJson && data.data) {
        resultsJson.textContent = JSON.stringify(data.data, null, 2);
    }
}

function initPortScanner() {
    /**
     * Initialize port scanner UI and wire up the scan button.
     */
    const startScanBtn = document.getElementById('startScanBtn');
    if (!startScanBtn) return;
    
    startScanBtn.addEventListener('click', async function() {
        const targetInput = document.getElementById('targetInput');
        const portsInput = document.getElementById('portsInput');
        
        if (!targetInput) {
            alert('Target input not found');
            return;
        }
        
        const target = targetInput.value.trim();
        if (!target) {
            alert('Please enter a target host/IP');
            return;
        }
        
        const ports = portsInput ? portsInput.value.trim() : '';
        const dryRun = false; // Dry-run option removed
        
        // Disable button during scan
        this.disabled = true;
        this.textContent = 'Scanning...';
        
        try {
            await runPortScan(target, ports, dryRun);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Start Scan';
        }
    });
}

// Password Assessment Functions
async function runAuthTest(passwords, leakFile = null, dry = false) {
    /**
     * Run password assessment via the API.
     * 
     * @param {string|Array} passwords - Passwords to assess (string with newlines or array)
     * @param {File|null} leakFile - Optional file containing leaked hashes
     * @param {boolean} dry - Dry run mode (always false now)
     * @returns {Promise<Object>} Assessment result
     */
    try {
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const resultsArea = document.getElementById('resultsArea');
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        let response;
        
        if (leakFile) {
            // Use FormData for file upload
            const formData = new FormData();
            const pwdText = Array.isArray(passwords) ? passwords.join('\n') : passwords;
            formData.append('passwords', pwdText);
            formData.append('leak_file', leakFile);
            formData.append('dry_run', dry.toString());
            
            response = await fetch('/api/auth_test', {
                method: 'POST',
                body: formData
            });
        } else {
            // Use JSON
            const pwdArray = Array.isArray(passwords) 
                ? passwords 
                : passwords.split('\n').filter(p => p.trim());
            
            response = await fetch('/api/auth_test', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    passwords: pwdArray,
                    dry_run: dry
                })
            });
        }
        
        const data = await response.json();
        
        // Hide progress
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.reason || 'Unknown error';
            alert('Assessment failed: ' + errorMsg);
            return data;
        }
        
        // Display results
        displayAuthResults(data);
        return data;
        
    } catch (error) {
        console.error('Password assessment error:', error);
        alert('Assessment failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

function displayAuthResults(data) {
    /**
     * Display password assessment results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    const resultsJson = document.getElementById('resultsJson');
    
    if (!resultsArea) return;
    
    resultsArea.style.display = 'block';
    
    // Display summary
    if (resultsSummary && data.summary) {
        const summary = data.summary;
        let summaryHtml = `
            <div class="summary-item">
                <strong>Total Passwords:</strong> ${summary.total || 0}
            </div>
            <div class="summary-item">
                <strong>Weak Passwords:</strong> <span style="color: #ff4444;">${summary.weak || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Found in Leak DB:</strong> <span style="color: #ff8800;">${summary.in_leak || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Mode:</strong> ${summary.dry_run ? 'Simulation' : 'Full Check'}
            </div>
        `;
        
        // Add identity and consent
        if (data.identity || data.consent) {
            summaryHtml += formatIdentityConsent(data.identity, data.consent);
        }
        
        resultsSummary.innerHTML = summaryHtml;
    }
    
    // Display download link
    if (resultsLinks) {
        let linksHtml = '<div class="download-links">';
        if (data.out_json) {
            linksHtml += `<a href="/${data.out_json}" download class="download-link">Download JSON Report</a>`;
        }
        linksHtml += '</div>';
        resultsLinks.innerHTML = linksHtml;
    }
    
    // Display JSON
    if (resultsJson && data.data) {
        resultsJson.textContent = JSON.stringify(data.data, null, 2);
    }
}

function initAuthTest() {
    /**
     * Initialize password assessment UI and wire up the button.
     */
    const startAuthTestBtn = document.getElementById('startAuthTestBtn');
    if (!startAuthTestBtn) return;
    
    startAuthTestBtn.addEventListener('click', async function() {
        const passwordsInput = document.getElementById('passwordsInput');
        const leakFileInput = document.getElementById('leakFileInput');
        
        if (!passwordsInput) {
            alert('Passwords input not found');
            return;
        }
        
        const passwords = passwordsInput.value.trim();
        if (!passwords) {
            alert('Please enter at least one password');
            return;
        }
        
        const leakFile = leakFileInput && leakFileInput.files.length > 0 
            ? leakFileInput.files[0] 
            : null;
        const dryRun = false; // Dry-run option removed
        
        // Disable button during assessment
        this.disabled = true;
        this.textContent = 'Running...';
        
        try {
            await runAuthTest(passwords, leakFile, dryRun);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Start Assessment';
        }
    });
}

// Stress Test / Load Test Functions
async function runStressTest(target, clients, requests_per_client, timeout, dry = false) {
    /**
     * Run load/stress test via the API.
     * 
     * @param {string} target - Target URL
     * @param {number} clients - Number of concurrent clients
     * @param {number} requests_per_client - Requests per client
     * @param {number} timeout - Request timeout in seconds
     * @param {boolean} dry - Dry run mode
     * @returns {Promise<Object>} Test result
     */
    try {
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const resultsArea = document.getElementById('resultsArea');
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        // Make API call
        const response = await fetch('/api/stress', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                target: target,
                clients: parseInt(clients),
                requests_per_client: parseInt(requests_per_client),
                timeout: parseFloat(timeout),
                dry_run: dry
            })
        });
        
        const data = await response.json();
        
        // Hide progress
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.reason || 'Unknown error';
            alert('Load test failed: ' + errorMsg);
            return data;
        }
        
        // Display results
        displayStressResults(data);
        return data;
        
    } catch (error) {
        console.error('Load test error:', error);
        alert('Load test failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

function displayStressResults(data) {
    /**
     * Display load test results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    const resultsImage = document.getElementById('resultsImage');
    const resultsJson = document.getElementById('resultsJson');
    
    if (!resultsArea) return;
    
    resultsArea.style.display = 'block';
    
    // Display summary
    if (resultsSummary && data.summary) {
        const summary = data.summary;
        let summaryHtml = `
            <div class="summary-item">
                <strong>Total Requests:</strong> ${summary.total || 0}
            </div>
            <div class="summary-item">
                <strong>Successful:</strong> <span style="color: #39ff14;">${summary.success || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Errors:</strong> <span style="color: #ff4444;">${summary.errors || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Avg Latency:</strong> ${summary.avg_latency_ms || 0}ms
            </div>
            <div class="summary-item">
                <strong>P50 Latency:</strong> ${summary.p50_ms || 0}ms
            </div>
            <div class="summary-item">
                <strong>P95 Latency:</strong> ${summary.p95_ms || 0}ms
            </div>
            <div class="summary-item">
                <strong>Throttle Events:</strong> <span style="color: #ff8800;">${summary.throttled_events || 0}</span>
            </div>
        `;
        
        // Add identity and consent
        if (data.identity || data.consent) {
            summaryHtml += formatIdentityConsent(data.identity, data.consent);
        }
        
        resultsSummary.innerHTML = summaryHtml;
    }
    
    // Display download links
    if (resultsLinks) {
        let linksHtml = '<div class="download-links">';
        if (data.out_json) {
            linksHtml += `<a href="/${data.out_json}" download class="download-link">Download JSON</a>`;
        }
        if (data.out_png) {
            linksHtml += `<a href="/${data.out_png}" download class="download-link">Download PNG</a>`;
        }
        linksHtml += '</div>';
        resultsLinks.innerHTML = linksHtml;
    }
    
    // Display PNG preview
    if (resultsImage && data.out_png) {
        resultsImage.innerHTML = `
            <h4 style="color: var(--neon-cyan); margin-bottom: 10px;">Latency Plot:</h4>
            <img src="/${data.out_png}" alt="Latency Plot" style="max-width: 100%; border: 2px solid var(--neon-cyan); border-radius: 4px;">
        `;
    }
    
    // Display JSON
    if (resultsJson && data.data) {
        resultsJson.textContent = JSON.stringify(data.data, null, 2);
    }
}

function initStressTest() {
    /**
     * Initialize stress test UI and wire up the button.
     */
    const startStressTestBtn = document.getElementById('startStressTestBtn');
    if (!startStressTestBtn) return;
    
    startStressTestBtn.addEventListener('click', async function() {
        const targetInput = document.getElementById('targetInput');
        const clientsInput = document.getElementById('clientsInput');
        const requestsPerClientInput = document.getElementById('requestsPerClientInput');
        const timeoutInput = document.getElementById('timeoutInput');
        
        if (!targetInput) {
            alert('Target input not found');
            return;
        }
        
        const target = targetInput.value.trim();
        if (!target) {
            alert('Please enter a target URL');
            return;
        }
        
        const clients = parseInt(clientsInput ? clientsInput.value : 50);
        if (clients > 200) {
            alert('Clients cannot exceed 200 (safety limit)');
            return;
        }
        
        const requestsPerClient = parseInt(requestsPerClientInput ? requestsPerClientInput.value : 1);
        const timeout = parseFloat(timeoutInput ? timeoutInput.value : 5.0);
        const dryRun = false; // Dry-run option removed
        
        // Disable button during test
        this.disabled = true;
        this.textContent = 'Running...';
        
        try {
            await runStressTest(target, clients, requestsPerClient, timeout, dryRun);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Start Load Test';
        }
    });
}

// Web Footprint Functions
async function runFootprint(target, dirs, subs, concurrency, rate_delay, dry = false) {
    /**
     * Run web footprint/discovery via the API.
     * 
     * @param {string} target - Target URL or domain
     * @param {string|Array} dirs - Directory paths to probe
     * @param {string|Array} subs - Subdomains to probe
     * @param {number} concurrency - Maximum concurrent requests
     * @param {number} rate_delay - Delay between requests
     * @param {boolean} dry - Dry run mode
     * @returns {Promise<Object>} Footprint result
     */
    try {
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const progressLog = document.getElementById('progressLog');
        const resultsArea = document.getElementById('resultsArea');
        
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (progressLog) {
            progressLog.innerHTML = '<div style="color: var(--neon-lime);">Starting footprint scan...</div>';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        // Parse dirs and subs if strings
        let dirsArray = dirs;
        if (typeof dirs === 'string') {
            dirsArray = dirs.split(/[,\n]/).map(d => d.trim()).filter(d => d);
        }
        
        let subsArray = subs;
        if (typeof subs === 'string') {
            subsArray = subs.split(/[,\n]/).map(s => s.trim()).filter(s => s);
        }
        
        // Make API call
        const response = await fetch('/api/footprint', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                target: target,
                dirs: dirsArray,
                subs: subsArray,
                concurrency: parseInt(concurrency),
                rate_delay: parseFloat(rate_delay),
                dry_run: dry
            })
        });
        
        const data = await response.json();
        
        // Hide progress
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.reason || 'Unknown error';
            alert('Footprint failed: ' + errorMsg);
            return data;
        }
        
        // Display results
        displayFootprintResults(data);
        return data;
        
    } catch (error) {
        console.error('Footprint error:', error);
        alert('Footprint failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

function displayFootprintResults(data) {
    /**
     * Display footprint results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    const resultsJson = document.getElementById('resultsJson');
    
    if (!resultsArea) return;
    
    resultsArea.style.display = 'block';
    
    // Display summary
    if (resultsSummary && data.summary) {
        const summary = data.summary;
        let summaryHtml = `
            <div class="summary-item">
                <strong>Directories Probed:</strong> ${summary.dirs_probed || 0}
            </div>
            <div class="summary-item">
                <strong>Directories Found:</strong> <span style="color: #39ff14;">${summary.dirs_found || 0}</span>
            </div>
            <div class="summary-item">
                <strong>Subdomains Probed:</strong> ${summary.subs_probed || 0}
            </div>
            <div class="summary-item">
                <strong>Subdomains Found:</strong> <span style="color: #39ff14;">${summary.subs_found || 0}</span>
            </div>
        `;
        
        // Add identity and consent
        if (data.identity || data.consent) {
            summaryHtml += formatIdentityConsent(data.identity, data.consent);
        }
        
        resultsSummary.innerHTML = summaryHtml;
    }
    
    // Display download links
    if (resultsLinks) {
        let linksHtml = '<div class="download-links">';
        if (data.out_json) {
            linksHtml += `<a href="/${data.out_json}" download class="download-link">Download JSON</a>`;
        }
        if (data.out_html) {
            linksHtml += `<a href="/${data.out_html}" target="_blank" class="download-link">View HTML Report</a>`;
        }
        linksHtml += '</div>';
        resultsLinks.innerHTML = linksHtml;
    }
    
    // Display JSON
    if (resultsJson && data.data) {
        resultsJson.textContent = JSON.stringify(data.data, null, 2);
    }
}

function initFootprint() {
    /**
     * Initialize web footprint UI and wire up the button.
     */
    const startFootprintBtn = document.getElementById('startFootprintBtn');
    if (!startFootprintBtn) return;
    
    startFootprintBtn.addEventListener('click', async function() {
        const targetInput = document.getElementById('targetInput');
        const dirsInput = document.getElementById('dirsInput');
        const subsInput = document.getElementById('subsInput');
        const concurrencyInput = document.getElementById('concurrencyInput');
        const rateDelayInput = document.getElementById('rateDelayInput');
        
        if (!targetInput) {
            alert('Target input not found');
            return;
        }
        
        const target = targetInput.value.trim();
        if (!target) {
            alert('Please enter a target URL or domain');
            return;
        }
        
        const dirs = dirsInput ? dirsInput.value.trim() : '';
        const subs = subsInput ? subsInput.value.trim() : '';
        const concurrency = parseInt(concurrencyInput ? concurrencyInput.value : 10);
        
        if (concurrency > 50) {
            alert('Concurrency cannot exceed 50 (safety limit)');
            return;
        }
        
        const rate_delay = parseFloat(rateDelayInput ? rateDelayInput.value : 0.2);
        if (rate_delay < 0.05) {
            alert('Rate delay must be at least 0.05 seconds');
            return;
        }
        
        const dryRun = false; // Dry-run option removed
        
        // Disable button during scan
        this.disabled = true;
        this.textContent = 'Running...';
        
        try {
            await runFootprint(target, dirs, subs, concurrency, rate_delay, dryRun);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Start Footprint';
        }
    });
}

// Packet Capture Functions
async function runPcapCapture(interface, count, timeout, dry = false) {
    /**
     * Run packet capture via the API.
     * 
     * @param {string} interface - Network interface to capture on
     * @param {number} count - Maximum number of packets
     * @param {number} timeout - Capture timeout in seconds
     * @param {boolean} dry - Dry run mode
     * @returns {Promise<Object>} Capture result
     */
    try {
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const progressLog = document.getElementById('progressLog');
        const resultsArea = document.getElementById('resultsArea');
        
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (progressLog) {
            progressLog.innerHTML = '<div style="color: var(--neon-lime);">Starting packet capture...</div>';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        // Make API call
        const response = await fetch('/api/pcap', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                interface: interface || 'lo',
                count: parseInt(count),
                timeout: parseInt(timeout),
                dry_run: dry
            })
        });
        
        const data = await response.json();
        
        // Hide progress
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.reason || 'Unknown error';
            alert('Packet capture failed: ' + errorMsg);
            return data;
        }
        
        // Display results
        displayPcapResults(data);
        return data;
        
    } catch (error) {
        console.error('Packet capture error:', error);
        alert('Packet capture failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

function displayPcapResults(data) {
    /**
     * Display packet capture results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    const resultsJson = document.getElementById('resultsJson');
    
    if (!resultsArea) return;
    
    resultsArea.style.display = 'block';
    
    // Display summary
    if (resultsSummary && data.summary) {
        const summary = data.summary;
        const protocols = summary.protocols_count || {};
        const topSrc = summary.top_src_ips || [];
        const topDst = summary.top_dst_ips || [];
        
        let protocolsHtml = '';
        for (const [proto, count] of Object.entries(protocols)) {
            protocolsHtml += `<div><strong>${proto}:</strong> ${count}</div>`;
        }
        
        let srcIpsHtml = '';
        topSrc.forEach(item => {
            srcIpsHtml += `<div>${item.ip}: ${item.count}</div>`;
        });
        
        let dstIpsHtml = '';
        topDst.forEach(item => {
            dstIpsHtml += `<div>${item.ip}: ${item.count}</div>`;
        });
        
        let summaryHtml = `
            <div class="summary-item">
                <strong>Interface:</strong> ${summary.iface || 'N/A'}
            </div>
            <div class="summary-item">
                <strong>Packets Captured:</strong> <span style="color: #39ff14;">${summary.packets_captured || 0}</span>
            </div>
            <div class="summary-item">
                <strong>First Packet:</strong> ${summary.first_ts || 'N/A'}
            </div>
            <div class="summary-item">
                <strong>Last Packet:</strong> ${summary.last_ts || 'N/A'}
            </div>
            <div class="summary-item" style="grid-column: 1 / -1;">
                <strong>Protocols:</strong>
                <div style="margin-top: 5px;">${protocolsHtml || 'None'}</div>
            </div>
            <div class="summary-item" style="grid-column: 1 / -1;">
                <strong>Top Source IPs:</strong>
                <div style="margin-top: 5px; font-family: 'Share Tech Mono', monospace;">${srcIpsHtml || 'None'}</div>
            </div>
            <div class="summary-item" style="grid-column: 1 / -1;">
                <strong>Top Destination IPs:</strong>
                <div style="margin-top: 5px; font-family: 'Share Tech Mono', monospace;">${dstIpsHtml || 'None'}</div>
            </div>
        `;
        
        // Add identity and consent
        if (data.identity || data.consent) {
            summaryHtml += formatIdentityConsent(data.identity, data.consent);
        }
        
        resultsSummary.innerHTML = summaryHtml;
    }
    
    // Display download links
    if (resultsLinks) {
        let linksHtml = '<div class="download-links">';
        if (data.out_pcap) {
            linksHtml += `<a href="/${data.out_pcap}" download class="download-link">Download PCAP</a>`;
        }
        if (data.out_json) {
            linksHtml += `<a href="/${data.out_json}" download class="download-link">Download JSON</a>`;
        }
        linksHtml += '</div>';
        resultsLinks.innerHTML = linksHtml;
    }
    
    // Display JSON
    if (resultsJson && data.summary) {
        resultsJson.textContent = JSON.stringify(data.summary, null, 2);
    }
}

function initPcap() {
    /**
     * Initialize packet capture UI and wire up the button.
     */
    const startPcapBtn = document.getElementById('startPcapBtn');
    if (!startPcapBtn) return;
    
    startPcapBtn.addEventListener('click', async function() {
        const interfaceInput = document.getElementById('interfaceInput');
        const countInput = document.getElementById('countInput');
        const timeoutInput = document.getElementById('timeoutInput');
        
        if (!interfaceInput) {
            alert('Interface input not found');
            return;
        }
        
        const interface = interfaceInput.value.trim() || 'lo';
        const count = parseInt(countInput ? countInput.value : 200);
        
        if (count > 2000) {
            alert('Count cannot exceed 2000 (safety limit)');
            return;
        }
        
        const timeout = parseInt(timeoutInput ? timeoutInput.value : 10);
        if (timeout > 300) {
            alert('Timeout cannot exceed 300 seconds (safety limit)');
            return;
        }
        
        const dryRun = false; // Dry-run option removed
        
        // Disable button during capture
        this.disabled = true;
        this.textContent = 'Capturing...';
        
        try {
            await runPcapCapture(interface, count, timeout, dryRun);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Start Capture';
        }
    });
}

// Report Generation Functions
async function createReport(reg = null) {
    /**
     * Generate comprehensive report via the API.
     * 
     * @param {string|null} reg - Registration number (optional)
     * @returns {Promise<Object>} Report result
     */
    try {
        // Show progress
        const progressArea = document.getElementById('progressArea');
        const progressText = document.getElementById('progressText');
        const resultsArea = document.getElementById('resultsArea');
        const step1 = document.getElementById('step1');
        const step2 = document.getElementById('step2');
        const step3 = document.getElementById('step3');
        const step4 = document.getElementById('step4');
        
        if (progressArea) {
            progressArea.style.display = 'block';
        }
        if (resultsArea) {
            resultsArea.style.display = 'none';
        }
        
        // Reset step indicators
        [step1, step2, step3, step4].forEach(step => {
            if (step) {
                step.style.color = 'var(--text-secondary)';
                step.textContent = step.textContent.replace(' ✓', '');
            }
        });
        
        // Update progress
        if (progressText) {
            progressText.textContent = 'Collecting files...';
        }
        if (step1) {
            step1.style.color = 'var(--neon-lime)';
        }
        
        // Make API call
        const response = await fetch('/api/report', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                reg: reg || null
            })
        });
        
        const data = await response.json();
        
        // Update progress steps
        if (step1) {
            step1.textContent = step1.textContent.replace(' ✓', '') + ' ✓';
            step1.style.color = 'var(--neon-cyan)';
        }
        if (step2) {
            step2.textContent = step2.textContent.replace(' ✓', '') + ' ✓';
            step2.style.color = 'var(--neon-lime)';
        }
        if (step3) {
            step3.textContent = step3.textContent.replace(' ✓', '') + ' ✓';
            step3.style.color = 'var(--neon-lime)';
        }
        if (step4) {
            step4.textContent = step4.textContent.replace(' ✓', '') + ' ✓';
            step4.style.color = 'var(--neon-lime)';
        }
        
        // Update progress bar and text
        const progressFill = document.getElementById('progressFill');
        if (progressFill) {
            progressFill.style.width = '100%';
        }
        if (progressText) {
            progressText.textContent = 'Report generation complete!';
        }
        
        // Hide progress after a delay
        if (progressArea) {
            setTimeout(() => {
                progressArea.style.display = 'none';
            }, 1500);
        }
        
        if (!response.ok || !data.ok) {
            const errorMsg = data.error || data.message || data.reason || 'Unknown error';
            console.error('Report generation failed:', errorMsg, data);
            alert('Report generation failed: ' + errorMsg);
            
            // Hide progress
            if (progressArea) {
                progressArea.style.display = 'none';
            }
            const noFilesMsg = document.getElementById('noFilesMessage');
            if (noFilesMsg) {
                noFilesMsg.style.display = 'none';
            }
            
            return data;
        }
        
        // Display results
        console.log('Report generation successful:', data);
        displayReportResults(data);
        return data;
        
    } catch (error) {
        console.error('Report generation error:', error);
        alert('Report generation failed: ' + error.message);
        
        // Hide progress
        const progressArea = document.getElementById('progressArea');
        if (progressArea) {
            progressArea.style.display = 'none';
        }
        
        return { ok: false, error: error.message };
    }
}

function displayReportResults(data) {
    /**
     * Display report generation results in the UI.
     * 
     * @param {Object} data - Result data from API
     */
    const resultsArea = document.getElementById('resultsArea');
    const resultsSummary = document.getElementById('resultsSummary');
    const resultsLinks = document.getElementById('resultsLinks');
    
    if (!resultsArea) return;
    
    // Get activity-based summary from new report structure
    const summary = data.summary || {};
    const totalActivities = summary.total_activities || 0;
    const toolsUsed = summary.tools_used || 0;
    const registration = summary.reg || 'N/A';
    const warnings = summary.warnings || [];
    const failures = summary.failures || [];
    
    // Show results area if we have activities or if reports were generated
    if (totalActivities > 0 || data.out_json || data.out_docx || data.out_pdf) {
        resultsArea.style.display = 'block';
        
        // Display summary
        if (resultsSummary) {
            let warningsHtml = '';
            if (warnings.length > 0) {
                warningsHtml = `<div class="report-info-item" style="color: #ff8800;">
                    <strong>Warnings:</strong> <span class="report-value">${warnings.join(', ')}</span>
                </div>`;
            }
            
            let failuresHtml = '';
            if (failures.length > 0) {
                failuresHtml = `<div class="report-info-item" style="color: #ff4444;">
                    <strong>Failures:</strong> <span class="report-value">${failures.join(', ')}</span>
                </div>`;
            }
            
            resultsSummary.innerHTML = `
                <div class="report-info">
                    <div class="report-info-item">
                        <strong>Registration:</strong> <span class="report-value">${registration}</span>
                    </div>
                    <div class="report-info-item">
                        <strong>Total Activities:</strong> <span class="report-value">${totalActivities}</span>
                    </div>
                    <div class="report-info-item">
                        <strong>Tools Used:</strong> <span class="report-value">${toolsUsed}</span>
                    </div>
                    ${warningsHtml}
                    ${failuresHtml}
                </div>
            `;
        }
        
        // Display download links - centered on same row
        if (resultsLinks) {
            let linksHtml = '<div class="download-links-row">';
            
            if (data.out_json) {
                linksHtml += `<a href="/download/report/json" class="download-btn">Download JSON</a>`;
            }
            if (data.out_docx) {
                linksHtml += `<a href="/download/report/docx" class="download-btn">Download DOCX</a>`;
            } else if (warnings.some(w => w.includes('DOCX'))) {
                linksHtml += `<span class="download-btn disabled">DOCX (not available)</span>`;
            }
            if (data.out_pdf) {
                linksHtml += `<a href="/download/report/pdf" class="download-btn">Download PDF</a>`;
            } else if (warnings.some(w => w.includes('PDF'))) {
                linksHtml += `<span class="download-btn disabled">PDF (not available)</span>`;
            }
            
            linksHtml += '</div>';
            resultsLinks.innerHTML = linksHtml;
        }
    } else {
        // Show message if no activities recorded
        resultsArea.style.display = 'block';
        if (resultsSummary) {
            resultsSummary.innerHTML = `
                <div class="report-info">
                    <div class="report-info-item" style="color: #ff8800;">
                        <strong>No activities recorded.</strong> Please use some tools first to generate activity logs.
                    </div>
                </div>
            `;
        }
        if (resultsLinks) {
            resultsLinks.innerHTML = '';
        }
    }
}

function initReport() {
    /**
     * Initialize report generation UI and wire up the button.
     */
    const createReportBtn = document.getElementById('createReportBtn');
    if (!createReportBtn) return;
    
    createReportBtn.addEventListener('click', async function() {
        const regInput = document.getElementById('regInput');
        const reg = regInput ? regInput.value.trim() : null;
        
        // Disable button during generation
        this.disabled = true;
        this.textContent = 'Generating...';
        
        try {
            await createReport(reg || null);
        } finally {
            // Re-enable button
            this.disabled = false;
            this.textContent = 'Create Report';
        }
    });
}

// Add pulse animation for FAB
const style = document.createElement('style');
style.textContent = `
    @keyframes pulse {
        0%, 100% {
            transform: scale(1);
        }
        50% {
            transform: scale(1.1);
        }
    }
`;
document.head.appendChild(style);
