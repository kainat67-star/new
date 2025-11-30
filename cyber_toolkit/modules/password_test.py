"""
Password Assessment Module

Offline password policy checking and hash simulation.
No online brute-force or external lookups.
"""

import hashlib
import json
import os
import re
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional
from collections import Counter


def entropy(password: str) -> float:
    """
    Calculate Shannon entropy estimate for a password (in bits).
    
    Args:
        password: Password string to analyze
        
    Returns:
        float: Entropy in bits
    """
    if not password:
        return 0.0
    
    # Count character frequencies
    char_counts = Counter(password)
    length = len(password)
    
    # Calculate Shannon entropy
    entropy_bits = 0.0
    for count in char_counts.values():
        probability = count / length
        if probability > 0:
            entropy_bits -= probability * math.log2(probability)
    
    # Multiply by length to get total entropy
    return entropy_bits * length


def check_policy(password: str, policy: Dict = None) -> Dict:
    """
    Check password against policy requirements.
    
    Args:
        password: Password to check
        policy: Policy dictionary with keys:
            - min_length (default: 8)
            - require_upper (default: True)
            - require_lower (default: True)
            - require_digit (default: True)
            - require_symbol (default: True)
        
    Returns:
        dict with keys: ok (bool), reasons (list), score (int 0-100)
    """
    if policy is None:
        policy = {
            'min_length': 8,
            'require_upper': True,
            'require_lower': True,
            'require_digit': True,
            'require_symbol': True
        }
    
    reasons = []
    score = 100
    
    # Check minimum length
    min_length = policy.get('min_length', 8)
    if len(password) < min_length:
        reasons.append(f"Password too short (minimum {min_length} characters)")
        score -= 30
    
    # Check for uppercase
    if policy.get('require_upper', True):
        if not re.search(r'[A-Z]', password):
            reasons.append("Missing uppercase letter")
            score -= 15
    
    # Check for lowercase
    if policy.get('require_lower', True):
        if not re.search(r'[a-z]', password):
            reasons.append("Missing lowercase letter")
            score -= 15
    
    # Check for digit
    if policy.get('require_digit', True):
        if not re.search(r'\d', password):
            reasons.append("Missing digit")
            score -= 15
    
    # Check for symbol
    if policy.get('require_symbol', True):
        if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>/?]', password):
            reasons.append("Missing special character")
            score -= 15
    
    # Ensure score is non-negative
    score = max(0, score)
    
    ok = len(reasons) == 0
    
    return {
        "ok": ok,
        "reasons": reasons,
        "score": score
    }


def mask_password(password: str) -> str:
    """
    Mask password for safe display: first char + stars + last char.
    
    Args:
        password: Password to mask
        
    Returns:
        str: Masked password (e.g., "P***d" for "Password")
    """
    if not password:
        return ""
    
    if len(password) <= 2:
        return "*" * len(password)
    
    return password[0] + "*" * (len(password) - 2) + password[-1]


def simulate_hash_check(
    passwords: List[str],
    leaked_hashes_file: Optional[str] = None,
    dry_run: bool = False,
    reg: str = None
) -> Dict:
    """
    Simulate password hash checking against leaked hashes (offline only).
    
    Args:
        passwords: List of passwords to check
        leaked_hashes_file: Path to file containing leaked SHA-256 hashes (one per line, hex)
        dry_run: If True, skip reading leak file and mark as simulated
        reg: Registration number
        
    Returns:
        dict with keys: ts, reg, summary (list), counts (dict)
    """
    # Load leaked hashes if file provided and not dry_run
    leaked_hashes = set()
    leak_file_used = False
    
    if not dry_run and leaked_hashes_file and os.path.exists(leaked_hashes_file):
        try:
            with open(leaked_hashes_file, 'r', encoding='utf-8') as f:
                for line in f:
                    hash_val = line.strip().lower()
                    # Validate hex format (64 chars for SHA-256)
                    if len(hash_val) == 64 and all(c in '0123456789abcdef' for c in hash_val):
                        leaked_hashes.add(hash_val)
            leak_file_used = True
        except Exception:
            # If file read fails, continue without leak checking
            pass
    
    # Process each password
    summary = []
    weak_count = 0
    in_leak_count = 0
    
    for password in passwords:
        if not password or not isinstance(password, str):
            continue
        
        # Calculate SHA-256 hash
        sha256_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
        
        # Calculate entropy
        pwd_entropy = entropy(password)
        
        # Check policy
        policy_result = check_policy(password)
        policy_ok = policy_result.get('ok', False)
        
        # Check if in leak database
        in_leak = sha256_hash in leaked_hashes if leak_file_used else False
        if in_leak:
            in_leak_count += 1
        
        # Determine if weak (low entropy or policy failure or in leak)
        is_weak = not policy_ok or pwd_entropy < 40 or in_leak
        if is_weak:
            weak_count += 1
        
        # Add to summary (masked password)
        summary.append({
            "pwd_mask": mask_password(password),
            "entropy": round(pwd_entropy, 2),
            "sha256": sha256_hash,
            "policy_ok": policy_ok,
            "policy_score": policy_result.get('score', 0),
            "policy_reasons": policy_result.get('reasons', []),
            "in_leak": in_leak,
            "is_weak": is_weak
        })
    
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "reg": reg or "UNKNOWN",
        "dry_run": dry_run,
        "leak_file_used": leak_file_used,
        "summary": summary,
        "counts": {
            "total": len(summary),
            "weak": weak_count,
            "in_leak": in_leak_count
        }
    }


def save_results(data: Dict, reg: str, prefix: str = 'auth') -> str:
    """
    Save password assessment results to JSON file.
    
    Args:
        data: Results dictionary
        reg: Registration number
        prefix: Filename prefix (default: 'auth')
        
    Returns:
        str: Relative path to saved file
    """
    # Ensure outputs directory exists
    outputs_dir = Path('outputs')
    outputs_dir.mkdir(exist_ok=True)
    
    # Generate safe filename with timestamp
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_reg = reg.replace('/', '_').replace('\\', '_') if reg else 'UNKNOWN'
    filename = f"{prefix}_{safe_reg}_{timestamp}.json"
    
    file_path = outputs_dir / filename
    
    # Save JSON
    with open(file_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    return f"outputs/{filename}"


# Legacy class for compatibility
class PasswordTest:
    def run(self):
        return {"status": "Password test module initialized"}
