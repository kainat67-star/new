"""
Identity and Consent Verification Module

This module handles parsing and validation of identity.txt and consent.txt files,
as well as maintaining append-only logs with SHA-256 verification.
"""

import os
import re
import hashlib
from datetime import datetime
from pathlib import Path


def parse_identity(path='identity.txt'):
    """
    Parse identity.txt file and extract team name and members.
    
    Args:
        path: Path to identity.txt file
        
    Returns:
        dict with keys: team (str), members (list of dicts with name, reg), raw (str)
    """
    identity = {
        'team': None,
        'members': [],
        'raw': ''
    }
    
    if not os.path.exists(path):
        return identity
    
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw_content = f.read()
            identity['raw'] = raw_content
        
        lines = raw_content.strip().split('\n')
        current_section = None
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
            
            # Check for Team line
            if line.startswith('Team:'):
                identity['team'] = line.split(':', 1)[1].strip()
            
            # Check for Members section
            elif line.lower().startswith('members:'):
                current_section = 'members'
            
            # Parse member entries (format: "- Name | REG")
            elif current_section == 'members' and line.startswith('-'):
                # Extract name and registration number
                # Format: "- Name | REG" or "- Name |REG" or "-Name | REG"
                match = re.match(r'-\s*(.+?)\s*\|\s*(.+)', line)
                if match:
                    name = match.group(1).strip()
                    reg = match.group(2).strip()
                    identity['members'].append({
                        'name': name,
                        'reg': reg
                    })
    
    except Exception as e:
        # Return partial data if parsing fails
        pass
    
    return identity


def parse_consent(path='consent.txt'):
    """
    Parse consent.txt file and extract approved targets, approver, and date.
    
    Args:
        path: Path to consent.txt file
        
    Returns:
        dict with keys: approved_targets (list), approved_by (str), date (str), raw (str)
    """
    consent = {
        'approved_targets': [],
        'approved_by': None,
        'date': None,
        'raw': ''
    }
    
    if not os.path.exists(path):
        return consent
    
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw_content = f.read()
            consent['raw'] = raw_content
        
        lines = raw_content.strip().split('\n')
        current_section = None
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
            
            # Check for Approved Targets section
            if line.lower().startswith('approved targets:'):
                current_section = 'targets'
            
            # Parse target entries
            elif current_section == 'targets' and line.startswith('-'):
                target = line[1:].strip()
                if target:
                    consent['approved_targets'].append(target)
            
            # Check for Approved By line
            elif line.startswith('Approved By:'):
                consent['approved_by'] = line.split(':', 1)[1].strip()
            
            # Check for Date line
            elif line.startswith('Date:'):
                consent['date'] = line.split(':', 1)[1].strip()
    
    except Exception as e:
        # Return partial data if parsing fails
        pass
    
    return consent


def get_primary_reg(identity_dict):
    """
    Extract the first member's registration number from identity dict.
    
    Args:
        identity_dict: Dictionary returned by parse_identity()
        
    Returns:
        str: Registration number or 'UNKNOWN' if not found
    """
    if identity_dict and identity_dict.get('members'):
        first_member = identity_dict['members'][0]
        if first_member and first_member.get('reg'):
            return first_member['reg']
    return 'UNKNOWN'


def check(identity_path='identity.txt', consent_path='consent.txt', dry_run=False):
    """
    Check identity and consent files for validity.
    
    Args:
        identity_path: Path to identity.txt
        consent_path: Path to consent.txt
        dry_run: If True, bypass file checks and return simulated OK
        
    Returns:
        dict with keys: ok (bool), reason (str), identity (dict or None), 
                        consent (dict or None), reg (str)
    """
    if dry_run:
        return {
            "ok": True,
            "reason": "dry_run",
            "identity": None,
            "consent": None,
            "reg": "DRYRUN"
        }
    
    # Parse files
    identity = parse_identity(identity_path)
    consent = parse_consent(consent_path)
    
    # Validate required fields
    if not identity.get('team'):
        return {
            "ok": False,
            "reason": "Missing team name in identity.txt",
            "identity": identity,
            "consent": consent,
            "reg": get_primary_reg(identity)
        }
    
    if not identity.get('members') or len(identity['members']) == 0:
        return {
            "ok": False,
            "reason": "No members found in identity.txt",
            "identity": identity,
            "consent": consent,
            "reg": get_primary_reg(identity)
        }
    
    # Check if at least one member has a registration number
    has_reg = False
    for member in identity['members']:
        if member.get('reg') and member['reg'].strip():
            has_reg = True
            break
    
    if not has_reg:
        return {
            "ok": False,
            "reason": "No member registration numbers found in identity.txt",
            "identity": identity,
            "consent": consent,
            "reg": "UNKNOWN"
        }
    
    if not consent.get('approved_by'):
        return {
            "ok": False,
            "reason": "Missing approved_by field in consent.txt",
            "identity": identity,
            "consent": consent,
            "reg": get_primary_reg(identity)
        }
    
    # All checks passed
    return {
        "ok": True,
        "reason": "Identity and consent verified",
        "identity": identity,
        "consent": consent,
        "reg": get_primary_reg(identity)
    }


def append_log(msg, reg):
    """
    Append a timestamped message to the log file and update SHA-256 digest.
    
    Args:
        msg: Message to log
        reg: Registration number (used in filename)
    """
    # Ensure logs directory exists
    logs_dir = Path('logs')
    logs_dir.mkdir(exist_ok=True)
    
    # Create log filename
    log_file = logs_dir / f'actions_{reg}.log'
    sha_file = logs_dir / f'actions_{reg}.log.sha256'
    
    # Create timestamp
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_line = f"[{timestamp}] {msg}\n"
    
    # Append to log file
    try:
        with open(log_file, 'a', encoding='utf-8') as f:
            f.write(log_line)
        
        # Calculate SHA-256 of entire log file
        with open(log_file, 'rb') as f:
            file_content = f.read()
            sha256_hash = hashlib.sha256(file_content).hexdigest()
        
        # Write SHA-256 to .sha256 file
        with open(sha_file, 'w', encoding='utf-8') as f:
            f.write(sha256_hash)
    
    except Exception as e:
        # Silently fail if logging fails (don't break the app)
        pass

