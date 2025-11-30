"""
Report Generator Module

Centralized logging and auto report generation.
Collects outputs, generates JSON, DOCX, and PDF reports.
"""

import json
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# Check for optional dependencies
try:
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
    from reportlab.lib import colors
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

try:
    from PIL import Image as PILImage
    PILLOW_AVAILABLE = True
except ImportError:
    PILLOW_AVAILABLE = False

import modules.identity_check as identity_check


def compute_sha256(file_path: str) -> str:
    """
    Compute SHA-256 hash of a file.
    
    Args:
        file_path: Path to file
        
    Returns:
        str: Hexadecimal SHA-256 hash
    """
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, 'rb') as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception:
        return ""


# DISABLED: parse_file_summary - Report generator no longer parses external JSON files
# This function is kept for legacy compatibility but is NOT used by create_report()
def parse_file_summary(file_path: str, file_type: str) -> Dict:
    """
    LEGACY FUNCTION - NOT USED BY REPORT GENERATOR
    
    Report generator now only uses in-memory activity_log.
    This function is disabled to prevent JSON parsing errors.
    """
    # Return empty summary - no JSON parsing
    return {
        "preview": None,
        "key_stats": {
            "type": "Legacy Function",
            "note": "File parsing disabled - using activity_log only"
        }
    }


def collect_outputs(reg: str, outputs_dir: str = 'outputs') -> Dict:
    """
    Scan outputs directory for files matching registration number and collect metadata.
    
    Args:
        reg: Registration number to match
        outputs_dir: Directory to scan
        
    Returns:
        dict with identity, consent, files list, and counts
    """
    # Parse identity
    identity = identity_check.parse_identity('identity.txt')
    
    # Parse consent
    consent = identity_check.parse_consent('consent.txt')
    
    # Ensure outputs directory exists
    outputs_path = Path(outputs_dir)
    outputs_path.mkdir(parents=True, exist_ok=True)
    
    # Find files matching reg
    files = []
    safe_reg = (reg.replace('/', '_').replace('\\', '_') if reg else '').strip() or 'UNKNOWN'
    
    for file_path in outputs_path.glob('*'):
        if not file_path.is_file():
            continue
        
        filename = file_path.name
        
        # Check if reg is in filename - strict matching (only if safe_reg != 'UNKNOWN')
        if safe_reg != 'UNKNOWN' and safe_reg.lower() in filename.lower():
                # Determine file type
                suffix = file_path.suffix.lower()
                if suffix == '.json':
                    file_type = 'json'
                elif suffix == '.pcap':
                    file_type = 'pcap'
                elif suffix in ['.png', '.jpg', '.jpeg']:
                    file_type = 'png'
                elif suffix == '.html':
                    file_type = 'html'
                else:
                    file_type = 'other'
                
                # Get file metadata
                stat = file_path.stat()
                sha256 = compute_sha256(str(file_path))
                summary = parse_file_summary(str(file_path), file_type)
                
                files.append({
                    "path": str(file_path),
                    "filename": filename,
                    "filetype": file_type,
                    "size_bytes": stat.st_size,
                    "sha256": sha256,
                    "ts": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    "summary": summary
                })
        
        # Sort by timestamp (newest first)
        files.sort(key=lambda x: x.get('ts', ''), reverse=True)
        
        # Count by type
        counts = {}
        for f in files:
            ftype = f.get('filetype', 'other')
            counts[ftype] = counts.get(ftype, 0) + 1
        
        return {
            "identity": identity,
            "consent": {
                "approved_targets": consent.get('approved_targets', []),
                "approved_by": consent.get('approved_by', 'N/A'),
                "date": consent.get('date', 'N/A')
            },
            "files": files,
            "counts": counts,
            "total_files": len(files),
            "reg": reg
        }


def generate_json_report(report_data: Dict, reg: str) -> str:
    """
    Generate JSON report file.
    
    IMPORTANT: This function ONLY writes JSON, it NEVER parses JSON.
    report_data is already a Python dict from activity_log.
    
    Args:
        report_data: Complete report data dictionary (Python dict, not JSON string)
        reg: Registration number
        
    Returns:
        str: Path to generated JSON file
    """
    try:
        # Ensure reports directory exists
        reports_dir = Path('reports')
        reports_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate filename
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        safe_reg = (reg.replace('/', '_').replace('\\', '_') if reg else '').strip() or 'UNKNOWN'
        json_filename = f"report_{safe_reg}_{timestamp}.json"
        json_path = reports_dir / json_filename
        
        # Validate report_data is a dict (not HTML or error string)
        if not isinstance(report_data, dict):
            raise ValueError(f"report_data must be a dict, got {type(report_data).__name__}")
        
        # HARD CHECK: Final validation - ensure no HTML in report_data before saving
        # Also sanitize datetimes and non-serializable objects
        activities = report_data.get('activities', [])
        for entry in activities:
            if isinstance(entry, dict):
                for key, value in entry.items():
                    if isinstance(value, str) and ("<!doctype" in value.lower() or "<html" in value.lower()):
                        entry[key] = "HTML error captured — logged as text"
                    elif isinstance(value, datetime):
                        entry[key] = value.isoformat()
                    elif not isinstance(value, (str, int, float, bool, list, dict, type(None))):
                        # Convert non-serializable objects to string
                        entry[key] = str(value)
        
        # Sanitize tool_sections
        tool_sections = report_data.get('tool_sections', {})
        for tool_name, tool_data in tool_sections.items():
            for activity in tool_data.get('activities', []):
                if isinstance(activity, dict):
                    for key, value in activity.items():
                        if isinstance(value, str) and ("<!doctype" in value.lower() or "<html" in value.lower()):
                            activity[key] = "HTML error captured — logged as text"
                        elif isinstance(value, datetime):
                            activity[key] = value.isoformat()
                        elif not isinstance(value, (str, int, float, bool, list, dict, type(None))):
                            activity[key] = str(value)
        
        # Write JSON directly - do NOT parse any external JSON
        # This is the ONLY place we write JSON - we NEVER read/parse JSON
        # Use default=str to handle any remaining non-serializable objects
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=4, default=str)
        
        # Verify file was created
        if not os.path.exists(json_path):
            raise Exception(f"JSON file was not created at {json_path}")
        
        return str(json_path)
    except Exception as e:
        error_msg = str(e) if e else "Unknown error"
        print(f"REPORT ERROR (JSON - actual): {repr(e)}")
        import traceback
        traceback.print_exc()
        raise Exception(f"Report generation failed: {error_msg}")


def generate_docx_report(report_data: Dict, reg: str, out_docx: Optional[str] = None) -> str:
    """
    Generate DOCX report file.
    
    Args:
        report_data: Complete report data dictionary
        reg: Registration number
        out_docx: Optional output path
        
    Returns:
        str: Path to generated DOCX file
    """
    try:
        if not DOCX_AVAILABLE:
            raise ImportError("python-docx is not installed. Please install it: pip install python-docx")
        
        # Ensure reports directory exists
        reports_dir = Path('reports')
        reports_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate filename
        if not out_docx:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            safe_reg = (reg.replace('/', '_').replace('\\', '_') if reg else '').strip() or 'UNKNOWN'
            docx_filename = f"report_{safe_reg}_{timestamp}.docx"
            out_docx = str(reports_dir / docx_filename)
        
        # Create document
        doc = Document()
        
        # Title page
        title = doc.add_heading('Cyber Toolkit Report', 0)
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        
        summary = report_data.get('summary', {})
        identity = report_data.get('identity', {})
        consent = report_data.get('consent', {})
        system_health = report_data.get('system_health', {})
        
        doc.add_paragraph(f'Generated: {summary.get("report_ts", datetime.now(timezone.utc).isoformat())}')
        doc.add_paragraph(f'Registration: {summary.get("reg", reg)}')
        if identity.get('team'):
            doc.add_paragraph(f'Team: {identity.get("team")}')
        doc.add_page_break()
        
        # 1. App Overview
        doc.add_heading('1. App Overview', 1)
        overview = report_data.get('app_overview', {})
        doc.add_paragraph(overview.get('description', 'Cyber Toolkit - Security testing application'))
        doc.add_paragraph('Available Tools:')
        for tool_desc in overview.get('tools', []):
            doc.add_paragraph(f'  • {tool_desc}', style='List Bullet')
        doc.add_paragraph(f"Technology: {overview.get('technology', 'N/A')}")
        doc.add_page_break()
        
        # 2. Identity and Consent
        doc.add_heading('2. Identity and Consent', 1)
        if identity.get('team'):
            doc.add_paragraph(f"Team: {identity.get('team')}")
        if identity.get('members'):
            doc.add_paragraph('Team Members:')
            for member in identity.get('members', []):
                doc.add_paragraph(f"  • {member.get('name', 'N/A')} | {member.get('reg', 'N/A')}", style='List Bullet')
        if consent.get('approved_by'):
            doc.add_paragraph(f"Approved By: {consent.get('approved_by')}")
        if consent.get('date'):
            doc.add_paragraph(f"Date: {consent.get('date')}")
        if consent.get('approved_targets'):
            doc.add_paragraph('Approved Targets:')
            for target in consent.get('approved_targets', []):
                doc.add_paragraph(f"  • {target}", style='List Bullet')
        doc.add_page_break()
        
        # 3. System Health Summary
        doc.add_heading('3. System Health Summary', 1)
        if system_health.get('cpu_percent') is not None:
            doc.add_paragraph(f"CPU Usage: {system_health.get('cpu_percent', 0):.1f}%")
        if system_health.get('memory_percent') is not None:
            doc.add_paragraph(f"Memory Usage: {system_health.get('memory_percent', 0):.1f}%")
        if system_health.get('uptime_hours') is not None:
            doc.add_paragraph(f"System Uptime: {system_health.get('uptime_hours', 0):.1f} hours")
        doc.add_page_break()
        
        # 4. Full Activity Timeline
        doc.add_heading('4. Full Activity Timeline', 1)
        activities = report_data.get('activities', [])
        if not activities:
            doc.add_paragraph("No activities recorded.")
        else:
            doc.add_paragraph(f"Total Activities: {len(activities)}")
            doc.add_paragraph()
            for i, entry in enumerate(activities, 1):
                if entry is None or not isinstance(entry, dict):
                    continue
                doc.add_heading(f"Activity {i}: {entry.get('tool', 'Unknown')}", 2)
                doc.add_paragraph(f"Timestamp: {entry.get('timestamp', 'N/A')}")
                doc.add_paragraph(f"Description: {entry.get('description', 'N/A')}")
                doc.add_paragraph(f"Logic: {entry.get('logic', 'N/A')}")
                doc.add_paragraph(f"Input: {entry.get('input', 'N/A')}")
                output_text = entry.get('output', 'N/A')
                # Truncate very long outputs
                if len(output_text) > 500:
                    output_text = output_text[:500] + "... (truncated)"
                doc.add_paragraph(f"Output: {output_text}")
                if i < len(activities):
                    doc.add_paragraph()  # Spacing
        doc.add_page_break()
        
        # 5. Detailed Tool Sections
        doc.add_heading('5. Detailed Tool Sections', 1)
        tool_sections = report_data.get('tool_sections', {})
        if not tool_sections:
            doc.add_paragraph("No tools were used.")
        else:
            for tool_name, tool_data in tool_sections.items():
                doc.add_heading(f"5.{list(tool_sections.keys()).index(tool_name) + 1} {tool_name}", 2)
                doc.add_paragraph(f"Purpose: {tool_data.get('description', 'N/A')}")
                doc.add_paragraph(f"Logic Summary: {tool_data.get('logic', 'N/A')}")
                doc.add_paragraph(f"Usage Count: {tool_data.get('count', 0)}")
                doc.add_paragraph()
                doc.add_heading("Inputs and Outputs:", 3)
                for j, activity in enumerate(tool_data.get('activities', []), 1):
                    doc.add_paragraph(f"Usage {j}:")
                    doc.add_paragraph(f"  Input: {activity.get('input', 'N/A')}", style='List Bullet')
                    output_text = activity.get('output', 'N/A')
                    if len(output_text) > 300:
                        output_text = output_text[:300] + "... (truncated)"
                    doc.add_paragraph(f"  Output: {output_text}", style='List Bullet')
                    doc.add_paragraph(f"  Timestamp: {activity.get('timestamp', 'N/A')}", style='List Bullet')
                doc.add_paragraph()
        doc.add_page_break()
        
        # 6. Final Summary
        doc.add_heading('6. Final Summary', 1)
        doc.add_paragraph(f"Total Tools Used: {summary.get('tools_used', 0)}")
        doc.add_paragraph(f"Total Activity Entries: {summary.get('total_activities', 0)}")
        
        warnings = summary.get('warnings', [])
        if warnings:
            doc.add_paragraph("Warnings:")
            for warning in warnings:
                doc.add_paragraph(f"  • {warning}", style='List Bullet')
        
        failures = summary.get('failures', [])
        if failures:
            doc.add_paragraph("Failures:")
            for failure in failures:
                doc.add_paragraph(f"  • {failure}", style='List Bullet')
        
        # Footer
        doc.add_page_break()
        footer_para = doc.add_paragraph()
        footer_para.add_run(f'Report generated: {summary.get("report_ts", datetime.now(timezone.utc).isoformat())}').italic = True
        footer_para.add_run(f'\nRegistration: {summary.get("reg", reg)}').italic = True
        
        # Save document
        doc.save(out_docx)
        
        # Verify file was created
        if not os.path.exists(out_docx):
            raise Exception(f"DOCX file was not created at {out_docx}")
        
        return str(out_docx) if os.path.exists(out_docx) else out_docx
    except Exception as e:
        error_msg = str(e) if e else "Unknown error"
        print(f"REPORT ERROR (DOCX - actual): {repr(e)}")
        import traceback
        traceback.print_exc()
        raise Exception(f"Report generation failed: {error_msg}")


def generate_pdf_report(report_data: Dict, reg: str, out_pdf: Optional[str] = None) -> str:
    """
    Generate PDF report file.
    
    Args:
        report_data: Complete report data dictionary
        reg: Registration number
        out_pdf: Optional output path
        
    Returns:
        str: Path to generated PDF file
    """
    try:
        if not PDF_AVAILABLE:
            raise ImportError("reportlab is not installed. Please install it: pip install reportlab")
        
        # Ensure reports directory exists
        reports_dir = Path('reports')
        reports_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate filename
        if not out_pdf:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            safe_reg = (reg.replace('/', '_').replace('\\', '_') if reg else '').strip() or 'UNKNOWN'
            pdf_filename = f"report_{safe_reg}_{timestamp}.pdf"
            out_pdf = str(reports_dir / pdf_filename)
        
        # Create PDF
        doc = SimpleDocTemplate(out_pdf, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#00ffff'),
            spaceAfter=30,
            alignment=1  # Center
        )
        story.append(Paragraph('Cyber Toolkit Report', title_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Metadata
        summary = report_data.get('summary', {})
        identity = report_data.get('identity', {})
        consent = report_data.get('consent', {})
        system_health = report_data.get('system_health', {})
        
        story.append(Paragraph(f'Generated: {summary.get("report_ts", datetime.now(timezone.utc).isoformat())}', styles['Normal']))
        story.append(Paragraph(f'Registration: {summary.get("reg", reg)}', styles['Normal']))
        if identity.get('team'):
            story.append(Paragraph(f'Team: {identity.get("team")}', styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # 1. App Overview
        story.append(Paragraph('1. App Overview', styles['Heading2']))
        overview = report_data.get('app_overview', {})
        story.append(Paragraph(overview.get('description', 'Cyber Toolkit - Security testing application'), styles['Normal']))
        story.append(Paragraph('Available Tools:', styles['Normal']))
        for tool_desc in overview.get('tools', []):
            story.append(Paragraph(f'  • {tool_desc}', styles['Normal']))
        story.append(Paragraph(f"Technology: {overview.get('technology', 'N/A')}", styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # 2. Identity and Consent
        story.append(Paragraph('2. Identity and Consent', styles['Heading2']))
        if identity.get('team'):
            story.append(Paragraph(f"Team: {identity.get('team')}", styles['Normal']))
        if identity.get('members'):
            story.append(Paragraph('Team Members:', styles['Normal']))
            for member in identity.get('members', []):
                story.append(Paragraph(f"  • {member.get('name', 'N/A')} | {member.get('reg', 'N/A')}", styles['Normal']))
        if consent.get('approved_by'):
            story.append(Paragraph(f"Approved By: {consent.get('approved_by')}", styles['Normal']))
        if consent.get('date'):
            story.append(Paragraph(f"Date: {consent.get('date')}", styles['Normal']))
        if consent.get('approved_targets'):
            story.append(Paragraph('Approved Targets:', styles['Normal']))
            for target in consent.get('approved_targets', []):
                story.append(Paragraph(f"  • {target}", styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # 3. System Health Summary
        story.append(Paragraph('3. System Health Summary', styles['Heading2']))
        if system_health.get('cpu_percent') is not None:
            story.append(Paragraph(f"CPU Usage: {system_health.get('cpu_percent', 0):.1f}%", styles['Normal']))
        if system_health.get('memory_percent') is not None:
            story.append(Paragraph(f"Memory Usage: {system_health.get('memory_percent', 0):.1f}%", styles['Normal']))
        if system_health.get('uptime_hours') is not None:
            story.append(Paragraph(f"System Uptime: {system_health.get('uptime_hours', 0):.1f} hours", styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # 4. Full Activity Timeline
        story.append(Paragraph('4. Full Activity Timeline', styles['Heading2']))
        activities = report_data.get('activities', [])
        if not activities:
            story.append(Paragraph("No activities recorded.", styles['Normal']))
        else:
            story.append(Paragraph(f"Total Activities: {len(activities)}", styles['Normal']))
            story.append(Spacer(1, 0.1*inch))
            for i, entry in enumerate(activities[:100], 1):  # Limit to 100 entries for PDF
                if entry is None or not isinstance(entry, dict):
                    continue
                story.append(Paragraph(f"Activity {i}: {entry.get('tool', 'Unknown')}", styles['Heading3']))
                story.append(Paragraph(f"Timestamp: {entry.get('timestamp', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Description: {entry.get('description', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Logic: {entry.get('logic', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Input: {entry.get('input', 'N/A')}", styles['Normal']))
                output_text = entry.get('output', 'N/A')
                if len(output_text) > 300:
                    output_text = output_text[:300] + "... (truncated)"
                story.append(Paragraph(f"Output: {output_text}", styles['Normal']))
                if i < len(activities) and i < 100:
                    story.append(Spacer(1, 0.1*inch))
        
        story.append(Spacer(1, 0.2*inch))
        
        # 5. Detailed Tool Sections
        story.append(Paragraph('5. Detailed Tool Sections', styles['Heading2']))
        tool_sections = report_data.get('tool_sections', {})
        if not tool_sections:
            story.append(Paragraph("No tools were used.", styles['Normal']))
        else:
            for tool_name, tool_data in list(tool_sections.items())[:10]:  # Limit to 10 tools for PDF
                story.append(Paragraph(f"{tool_name}", styles['Heading3']))
                story.append(Paragraph(f"Purpose: {tool_data.get('description', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Logic Summary: {tool_data.get('logic', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Usage Count: {tool_data.get('count', 0)}", styles['Normal']))
                story.append(Spacer(1, 0.1*inch))
        
        story.append(Spacer(1, 0.2*inch))
        
        # 6. Final Summary
        story.append(Paragraph('6. Final Summary', styles['Heading2']))
        story.append(Paragraph(f"Total Tools Used: {summary.get('tools_used', 0)}", styles['Normal']))
        story.append(Paragraph(f"Total Activity Entries: {summary.get('total_activities', 0)}", styles['Normal']))
        
        warnings = summary.get('warnings', [])
        if warnings:
            story.append(Paragraph("Warnings:", styles['Normal']))
            for warning in warnings:
                story.append(Paragraph(f"  • {warning}", styles['Normal']))
        
        failures = summary.get('failures', [])
        if failures:
            story.append(Paragraph("Failures:", styles['Normal']))
            for failure in failures:
                story.append(Paragraph(f"  • {failure}", styles['Normal']))
        
        # Build PDF
        doc.build(story)
        
        # Verify file was created
        if not os.path.exists(out_pdf):
            raise Exception(f"PDF file was not created at {out_pdf}")
        
        return str(out_pdf) if os.path.exists(out_pdf) else out_pdf
    except Exception as e:
        error_msg = str(e) if e else "Unknown error"
        print(f"REPORT ERROR (PDF - actual): {repr(e)}")
        import traceback
        traceback.print_exc()
        raise Exception(f"Report generation failed: {error_msg}")


def create_report(reg: str, activity_log: List[Dict] = None) -> Dict:
    """
    Create complete report (JSON, DOCX, PDF) based on activity log.
    
    IMPORTANT: This function does NOT parse any JSON files.
    It only uses the activity_log list which contains Python objects.
    All report data is built directly from activity_log.
    
    Args:
        reg: Registration number
        activity_log: List of activity entries from session (Python objects, not JSON strings)
        
    Returns:
        dict with paths to generated reports and summary
    """
    try:
        # Normalize reg and validate activity_log at start
        safe_reg = (reg.replace('/', '_').replace('\\', '_') if isinstance(reg, str) and reg.strip() else 'UNKNOWN')
        
        # DEBUG: Print activity log
        print("DEBUG activity log:", activity_log)
        print("REPORT DEBUG: safe_reg=", safe_reg, "activities=", len(activity_log) if isinstance(activity_log, list) else 0)
        
        # Validate activity_log
        if activity_log is None:
            activity_log = []
        
        if not isinstance(activity_log, list):
            print("REPORT ERROR: activity_log is not a list")
            raise ValueError("activity_log must be a list")
        
        # Filter out None entries
        activity_log = [entry for entry in activity_log if entry is not None]
        
        # HARD CHECK: Protect against HTML in activity_log - convert strings to text
        cleaned_log = []
        for i, item in enumerate(activity_log):
            if isinstance(item, str):
                # If it's a string and contains HTML, convert to text
                if "<!doctype" in item.lower() or "<html" in item.lower():
                    print(f"WARNING: HTML detected in activity_log[{i}], converting to text")
                    cleaned_log.append({
                        "tool": "Error",
                        "description": "HTML error page detected",
                        "logic": "Error handling",
                        "input": "N/A",
                        "output": "HTML error captured — logged as text",
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    })
                else:
                    # String that's not HTML - might be JSON string, skip it
                    print(f"WARNING: String found in activity_log[{i}], skipping (expected dict)")
                    continue
            elif isinstance(item, dict):
                # HARD CHECK: Validate dict entries don't contain HTML strings
                sanitized_item = {}
                for key, value in item.items():
                    if isinstance(value, str):
                        if "<!doctype" in value.lower() or "<html" in value.lower():
                            print(f"WARNING: HTML detected in activity_log[{i}][{key}], converting to text")
                            sanitized_item[key] = "HTML error captured — logged as text"
                        else:
                            sanitized_item[key] = value
                    else:
                        sanitized_item[key] = value
                cleaned_log.append(sanitized_item)
            else:
                # Invalid type
                print(f"WARNING: Invalid type in activity_log[{i}]: {type(item).__name__}, skipping")
                continue
        
        activity_log = cleaned_log
        
        # Validate each entry is a dict (Python object, not JSON string)
        for i, entry in enumerate(activity_log):
            if not isinstance(entry, dict):
                print(f"REPORT ERROR: activity_log[{i}] is not a dict, got {type(entry).__name__}")
                # Remove invalid entries
                activity_log = [e for e in activity_log if isinstance(e, dict)]
                break
        
        # Get identity and consent (these parse text files, not JSON)
        identity = identity_check.parse_identity('identity.txt')
        consent = identity_check.parse_consent('consent.txt')
        
        # Get system health information
        try:
            import psutil
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory()
            memory_percent = memory.percent
            uptime_seconds = (datetime.now(timezone.utc) - datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc)).total_seconds()
            uptime_hours = uptime_seconds / 3600
        except ImportError:
            cpu_percent = None
            memory_percent = None
            uptime_hours = None
        except Exception:
            cpu_percent = None
            memory_percent = None
            uptime_hours = None
        
        # Build report data structure - ONLY from activity_log, NO external JSON files
        # HARD CHECK: Sanitize entries (convert datetimes & strip HTML)
        for entry in activity_log:
            if isinstance(entry, dict):
                for key, value in entry.items():
                    if isinstance(value, datetime):
                        entry[key] = value.isoformat()
                    elif isinstance(value, str) and "<!doctype" in value.lower():
                        entry[key] = "HTML error captured — logged as text"
                    elif not isinstance(value, (str, int, float, bool, list, dict, type(None))):
                        # Convert non-serializable objects to string
                        entry[key] = str(value)
        
        # Build comprehensive report data structure
        # Group activities by tool for detailed sections
        tools_used = set(entry.get("tool", "Unknown") for entry in activity_log if isinstance(entry, dict))
        tool_sections = {}
        for tool_name in tools_used:
            tool_activities = [e for e in activity_log if isinstance(e, dict) and e.get("tool") == tool_name]
            tool_sections[tool_name] = {
                "count": len(tool_activities),
                "activities": tool_activities,
                "description": tool_activities[0].get("description", "N/A") if tool_activities else "N/A",
                "logic": tool_activities[0].get("logic", "N/A") if tool_activities else "N/A"
            }
        
        report_data = {
            "report_ts": datetime.now(timezone.utc).isoformat(),
            "reg": safe_reg,
            "app_overview": {
                "name": "Cyber Toolkit",
                "description": "A comprehensive cybersecurity testing and analysis toolkit for ethical penetration testing and security assessment.",
                "tools": [
                    "Port Scanner - Scans target hosts for open ports and service banners",
                    "Password Strength Tester - Assesses password strength using entropy analysis",
                    "DOS / Load Tester - Performs ethical load testing with auto-throttling",
                    "Web Discovery - Probes web targets for hidden directories and subdomains",
                    "Packet Capture - Captures network packets for traffic analysis"
                ],
                "technology": "Built with Flask (Python), asynchronous networking, and security-focused libraries for comprehensive security testing."
            },
            "identity": identity,
            "consent": consent,
            "system_health": {
                "cpu_percent": cpu_percent,
                "memory_percent": memory_percent,
                "uptime_hours": uptime_hours
            },
            "summary": {
                "total_activities": len(activity_log),
                "tools_used": len(tools_used),
                "reg": safe_reg,
                "report_ts": datetime.now(timezone.utc).isoformat(),
                "warnings": [],
                "failures": []
            },
            "activities": activity_log,
            "tool_sections": tool_sections
        }
        
        # Generate JSON report - directly from report_data dict, NO JSON parsing
        json_path = None
        try:
            json_path = generate_json_report(report_data, safe_reg)
        except Exception as e:
            error_msg = str(e) if e else "Unknown error"
            print(f"REPORT ERROR (JSON - actual): {repr(e)}")
            import traceback
            traceback.print_exc()
            report_data['summary']['failures'].append(f"JSON generation failed: {error_msg}")
        
        # Generate DOCX report
        docx_path = None
        try:
            docx_path = generate_docx_report(report_data, safe_reg)
        except ImportError as e:
            print(f"REPORT ERROR (DOCX Import): {repr(e)}")
            report_data['summary']['warnings'].append(f"DOCX generation unavailable: {str(e)}")
        except Exception as e:
            error_msg = str(e) if e else "Unknown error"
            print(f"REPORT ERROR (DOCX - actual): {repr(e)}")
            import traceback
            traceback.print_exc()
            report_data['summary']['warnings'].append(f"DOCX generation failed: {error_msg}")
        
        # Generate PDF report
        pdf_path = None
        try:
            pdf_path = generate_pdf_report(report_data, safe_reg)
        except ImportError as e:
            print(f"REPORT ERROR (PDF Import): {repr(e)}")
            report_data['summary']['warnings'].append(f"PDF generation unavailable: {str(e)}")
        except Exception as e:
            error_msg = str(e) if e else "Unknown error"
            print(f"REPORT ERROR (PDF - actual): {repr(e)}")
            import traceback
            traceback.print_exc()
            report_data['summary']['warnings'].append(f"PDF generation failed: {error_msg}")
        
        # Log report generation
        try:
            paths_str = ", ".join([p for p in [json_path, docx_path, pdf_path] if p])
            identity_check.append_log(f"report generated: {paths_str}", safe_reg)
        except Exception:
            pass
        
        # Ensure all paths are strings and exist
        result_paths = {}
        for key, path in [("json", json_path), ("docx", docx_path), ("pdf", pdf_path)]:
            if path and os.path.exists(path):
                result_paths[key] = str(path)
            else:
                result_paths[key] = None
        
        return {
            "json": result_paths.get("json"),
            "docx": result_paths.get("docx"),
            "pdf": result_paths.get("pdf"),
            "summary": report_data['summary']
        }
        
    except Exception as e:
        error_msg = str(e) if e else "Unknown error"
        print(f"REPORT ERROR (actual): {repr(e)}")
        import traceback
        traceback.print_exc()
        # Print first 5 activity_log entries for inspection if JSON fails
        if activity_log and isinstance(activity_log, list):
            print("REPORT DEBUG: First 5 activity_log entries:")
            for i, entry in enumerate(activity_log[:5], 1):
                print(f"  Entry {i}: {type(entry).__name__} - {str(entry)[:100]}")
        return {
            "json": None,
            "docx": None,
            "pdf": None,
            "summary": {
                "total_activities": 0,
                "tools_used": 0,
                "warnings": [],
                "failures": [f"Report generation failed: {error_msg}"]
            }
        }


# Legacy class for compatibility
class ReportGenerator:
    def run(self):
        return {"status": "Report generator module initialized"}
