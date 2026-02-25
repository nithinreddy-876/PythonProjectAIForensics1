from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from datetime import datetime
import os

def make_case_pdf(output_path: str, case, evidence, custody, events=None, signed_by=""):
    c = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    left = 40
    y = height - 50
    
    from utils.document_analyzer import analyze_document, get_file_extension
    
    image_extensions = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp']
    doc_extensions = ['pdf', 'doc', 'docx', 'xlsx', 'pptx']
    analyzed_files = {}
    
    # Analyze all evidence files based on their actual file extension
    for e in evidence:
        ext = get_file_extension(e.get('filepath', ''))
        if ext.lower() in image_extensions + doc_extensions:
            try:
                if os.path.exists(e.get('filepath', '')):
                    analyzed_files[e['id']] = analyze_document(e['filepath'])
            except Exception as ex:
                print(f"Error analyzing {e.get('filename')}: {ex}")

    def header():
        nonlocal y
        c.setFont("Helvetica-Bold", 16)
        c.drawString(left, y, "AI Forensics Assistant - Investigation Report")
        y -= 18
        c.setFont("Helvetica", 10)
        c.drawString(left, y, f"Generated (UTC): {datetime.utcnow().isoformat()}Z")
        y -= 10
        c.setLineWidth(1)
        c.line(left, y, width - left, y)
        y -= 18

    def new_page_if_needed():
        nonlocal y
        if y < 90:
            c.showPage()
            y = height - 50
            header()

    def section(title):
        nonlocal y
        new_page_if_needed()
        c.setFont("Helvetica-Bold", 12)
        c.drawString(left, y, title)
        y -= 12
        c.setLineWidth(0.5)
        c.line(left, y, width - left, y)
        y -= 14

    def line(txt, bold=False, indent=0):
        nonlocal y
        new_page_if_needed()
        c.setFont("Helvetica-Bold" if bold else "Helvetica", 10)
        c.drawString(left + indent, y, str(txt)[:120 - indent])
        y -= 14

    def format_file_size(size_bytes):
        """Convert bytes to human readable format"""
        if size_bytes < 1024:
            return f"{size_bytes} bytes"
        elif size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.2f} KB"
        elif size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.2f} MB"
        else:
            return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"

    def get_authenticity_meaning(score, status):
        """Get human-readable explanation of authenticity"""
        if score >= 90:
            return "This file appears to be ORIGINAL and UNMODIFIED. No signs of tampering detected."
        elif score >= 70:
            return "This file appears to be LIKELY AUTHENTIC with minor concerns."
        elif score >= 50:
            return "This file shows SUSPICIOUS characteristics. Further investigation recommended."
        else:
            return "This file shows HIGH RISK of MODIFICATION or TAMPERING. Exercise caution."

    header()

    section("Case Details")
    line(f"Case ID: {case['id']}")
    line(f"Case Name: {case['name']}")
    line(f"Created At (UTC): {case['created_at']}")

    # Evidence Summary
    section("Evidence Summary")
    if not evidence:
        line("No evidence uploaded.")
    else:
        for e in evidence:
            ext = get_file_extension(e.get('filepath', ''))
            size_str = format_file_size(e['size_bytes'])
            line(f"- {e['filename']} | Type: {e['filetype']} | Size: {size_str}")
            
            # If analyzed, show status
            if e['id'] in analyzed_files:
                analysis = analyzed_files[e['id']]
                status = analysis.get('authentication_status', 'UNKNOWN')
                score = analysis.get('authenticity_score', 0)
                status_icon = "[OK]" if status == 'AUTHENTICATED' else "[WARN]" if status == 'SUSPICIOUS' else "[FAIL]"
                line(f"    {status_icon} Authenticity: {score}% - {status}", indent=5)

    section("Chain of Custody (Audit Trail)")
    if not custody:
        line("No custody records.")
    else:
        for r in custody:
            line(f"- {r['timestamp']} | {r['actor']} | {r['action']}")
            if r.get("details"):
                line(f"  {r['details']}", indent=20)

    section("Forensic Document & Image Authentication Analysis")
    
    if not analyzed_files:
        line("No analysable documents/images in evidence.")
        line("(Supported: JPG, JPEG, PNG, GIF, BMP, PDF, DOCX)")
    else:
        line("Forensic analysis of uploaded evidence files for authenticity verification.")
        line("")
        
        # Detailed analysis for each analyzed file
        for e in evidence:
            if e['id'] in analyzed_files:
                analysis = analyzed_files[e['id']]
                
                score = analysis.get('authenticity_score', 0)
                status = analysis.get('authentication_status', 'UNKNOWN')
                
                line("")
                line(f"EVIDENCE FILE: {analysis['filename']}", bold=True)
                
                # File metadata - Human readable info
                doc_info = analysis.get('document_info', {})
                line("")
                line("FILE INFORMATION:", bold=True)
                line(f"  Document Type: {doc_info.get('type', 'Unknown Document')}")
                line(f"  File Extension: .{analysis['extension'].upper()}")
                line(f"  File Size: {format_file_size(analysis['size_bytes'])}")
                
                # Get file system dates
                try:
                    file_stats = os.stat(analysis['filepath'])
                    created = datetime.fromtimestamp(file_stats.st_ctime).strftime("%Y-%m-%d %H:%M:%S")
                    modified = datetime.fromtimestamp(file_stats.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                    line(f"  Created Date: {created}")
                    line(f"  Modified Date: {modified}")
                except:
                    pass
                
                # Document properties
                if doc_info.get('title'):
                    line(f"  Document Title: {doc_info['title']}")
                if doc_info.get('author'):
                    line(f"  Author: {doc_info['author']}")
                if doc_info.get('created'):
                    line(f"  Created (Internal): {doc_info['created'][:10]}")
                if doc_info.get('last_modified_by'):
                    line(f"  Last Modified By: {doc_info['last_modified_by']}")
                if doc_info.get('slide_count'):
                    line(f"  Number of Slides: {doc_info['slide_count']}")
                
                # Authenticity Analysis
                line("")
                line("AUTHENTICITY ANALYSIS:", bold=True)
                
                # Draw authentication bar
                bar_w = 150
                bar_h = 20
                bar_x = left
                bar_y = y - 10
                
                # Background
                c.setFillColorRGB(0.85, 0.85, 0.85)
                c.rect(bar_x, bar_y, bar_w, bar_h, fill=1, stroke=0)
                
                # Fill based on score
                fill_w = (score / 100.0) * bar_w
                if score >= 80:
                    c.setFillColorRGB(0.1, 0.7, 0.1)
                elif score >= 50:
                    c.setFillColorRGB(0.9, 0.7, 0.1)
                else:
                    c.setFillColorRGB(0.9, 0.2, 0.2)
                
                c.rect(bar_x, bar_y, fill_w, bar_h, fill=1, stroke=0)
                
                # Percentage text
                c.setFillColorRGB(0, 0, 0)
                c.setFont("Helvetica-Bold", 12)
                c.drawString(bar_x + bar_w + 10, bar_y + 5, f"{score}%")
                
                c.setFont("Helvetica", 10)
                y = bar_y - 20
                
                # Status with meaning
                line(f"Status: {status}")
                line(f"Risk Level: {analysis['risk_level'].upper()}")
                
                # Human-readable explanation
                line("")
                line("MEANING:", bold=True)
                meaning = get_authenticity_meaning(score, status)
                c.setFont("Helvetica", 9)
                # Wrap the meaning text
                words = meaning.split()
                line_text = ""
                for word in words:
                    if len(line_text + word) < 80:
                        line_text += word + " "
                    else:
                        line(line_text.strip())
                        line_text = word + " "
                if line_text:
                    line(line_text.strip())
                
                c.setFont("Helvetica", 10)
                y -= 5
                
                # Forensic findings details
                line("")
                line("FORENSIC DETAILS:", bold=True)
                
                sig = analysis.get('signature', {})
                if sig.get('verified'):
                    line(f"  [PASS] File signature verified - matches {analysis['extension'].upper()} format")
                else:
                    line(f"  [ALERT] Signature mismatch - file may be disguised")
                
                exif = analysis.get('exif', {})
                if exif.get('found'):
                    if exif.get('software'):
                        line(f"  [ALERT] Edited with software: {exif['software']}")
                    if exif.get('gps_latitude'):
                        line(f"  [INFO] GPS location data present in file")
                    if exif.get('datetime_original'):
                        line(f"  [INFO] Original capture date: {exif['datetime_original']}")
                    if exif.get('camera_make') or exif.get('camera_model'):
                        camera = f"{exif.get('camera_make', '')} {exif.get('camera_model', '')}".strip()
                        if camera:
                            line(f"  [INFO] Camera: {camera}")
                else:
                    line(f"  [INFO] No EXIF metadata found (normal for documents)")
                
                manip = analysis.get('manipulation', {})
                if manip.get('manipulated'):
                    line(f"  [ALERT] Manipulation detected!")
                    for indicator in manip.get('indicators', []):
                        line(f"    - {indicator}", indent=10)
                else:
                    line(f"  [PASS] No signs of manipulation detected")
                
                flags = analysis.get('negative_flags', [])
                if flags:
                    line(f"  [WARN] Forensic Flags:")
                    for flag in flags:
                        line(f"    - {flag}", indent=10)
                
                y -= 8

    section("Attack Timeline")
    if not events:
        line("No timeline events yet.")
    else:
        for ev in events:
            line(f"- {ev['timestamp']} | {ev['event_type']} | {ev['severity']}")

    section("Sign-Off")
    signed_by = signed_by or "__________________"
    line(f"Prepared By: {signed_by}")
    line("Signature: _______________________________")
    line(f"Date (UTC): {datetime.utcnow().date().isoformat()}")

    c.save()

