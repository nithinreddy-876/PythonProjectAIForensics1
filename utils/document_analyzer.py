"""
Image and Document Authentication Analyzer
Analyzes uploaded files for:
1. EXIF Metadata Extraction
2. File Signature Verification
3. Image Manipulation Detection
4. Document Properties Extraction
"""

import os
import struct
import hashlib
import re
from datetime import datetime
from pathlib import Path


# File signature database (magic bytes)
FILE_SIGNATURES = {
    'jpg': [b'\xFF\xD8\xFF\xE0', b'\xFF\xD8\xFF\xE1', b'\xFF\xD8\xFF\xE2'],
    'jpeg': [b'\xFF\xD8\xFF\xE0', b'\xFF\xD8\xFF\xE1', b'\xFF\xD8\xFF\xE2'],
    'png': [b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A'],
    'gif': [b'\x47\x49\x46\x38\x37\x61', b'\x47\x49\x46\x38\x39\x61'],
    'bmp': [b'\x42\x4D'],
    'webp': [b'RIFF'],
    'tiff': [b'\x49\x49\x2A\x00', b'\x4D\x4D\x00\x2A'],
    'pdf': [b'\x25\x50\x44\x46'],
    'docx': [b'\x50\x4B\x03\x04'],
    'doc': [b'\xD0\xCF\x11\xE0'],
    'xlsx': [b'\x50\x4B\x03\x04'],
    'pptx': [b'\x50\x4B\x03\x04'],
    'zip': [b'\x50\x4B\x03\x04'],
}


def get_file_extension(filepath: str) -> str:
    return Path(filepath).suffix.lower().lstrip('.')


def verify_file_signature(filepath: str) -> dict:
    result = {
        'verified': False,
        'detected_type': None,
        'expected_type': None,
        'signature_matches': False,
        'details': []
    }
    
    try:
        with open(filepath, 'rb') as f:
            header = f.read(16)
        
        if not header:
            result['details'].append("Could not read file header")
            return result
        
        expected_ext = get_file_extension(filepath)
        result['expected_type'] = expected_ext
        
        for file_type, signatures in FILE_SIGNATURES.items():
            for sig in signatures:
                if header.startswith(sig):
                    result['detected_type'] = file_type
                    result['signature_matches'] = (file_type == expected_ext)
                    result['verified'] = result['signature_matches']
                    
                    if result['signature_matches']:
                        result['details'].append(f"Signature matches {file_type.upper()} format")
                    else:
                        result['details'].append(f"WARNING: File signature indicates {file_type.upper()} but extension suggests {expected_ext.upper()}")
                    return result
        
        result['details'].append("Unknown file format - no matching signature found")
        result['detected_type'] = 'unknown'
        
    except Exception as e:
        result['details'].append(f"Error analyzing signature: {str(e)}")
    
    return result


def extract_exif_metadata(filepath: str) -> dict:
    metadata = {
        'found': False,
        'camera_make': None,
        'camera_model': None,
        'software': None,
        'datetime_original': None,
        'gps_latitude': None,
        'gps_longitude': None,
        'image_width': None,
        'image_height': None,
        'details': []
    }
    
    ext = get_file_extension(filepath)
    
    if ext not in ['jpg', 'jpeg', 'png', 'tiff', 'webp']:
        metadata['details'].append(f"EXIF extraction not supported for {ext.upper()} files")
        return metadata
    
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS
        
        with Image.open(filepath) as img:
            metadata['found'] = True
            metadata['image_width'] = img.width
            metadata['image_height'] = img.height
            metadata['details'].append(f"Dimensions: {img.width}x{img.height}")
            
            exif_data = img._getexif()
            if exif_data:
                for tag_id, value in exif_data.items():
                    tag = TAGS.get(tag_id, tag_id)
                    
                    if tag == 'Make':
                        metadata['camera_make'] = value
                        metadata['details'].append(f"Camera Make: {value}")
                    elif tag == 'Model':
                        metadata['camera_model'] = value
                        metadata['details'].append(f"Camera Model: {value}")
                    elif tag == 'Software':
                        metadata['software'] = value
                        metadata['details'].append(f"Software: {value}")
                    elif tag == 'DateTimeOriginal':
                        metadata['datetime_original'] = value
                        metadata['details'].append(f"Date Taken: {value}")
                    
                    if tag == 'GPSInfo':
                        gps_data = {}
                        for gps_tag, gps_value in value.items():
                            gps_tag_name = GPSTAGS.get(gps_tag, gps_tag)
                            gps_data[gps_tag_name] = gps_value
                        
                        if 'GPSLatitude' in gps_data and 'GPSLatitudeRef' in gps_data:
                            lat = gps_data['GPSLatitude']
                            lat_ref = gps_data['GPSLatitudeRef']
                            metadata['gps_latitude'] = f"{lat[0]} deg {lat[1]} min {lat[2]:.2f} sec {lat_ref}"
                        
                        if 'GPSLongitude' in gps_data and 'GPSLongitudeRef' in gps_data:
                            lon = gps_data['GPSLongitude']
                            lon_ref = gps_data['GPSLongitudeRef']
                            metadata['gps_longitude'] = f"{lon[0]} deg {lon[1]} min {lon[2]:.2f} sec {lon_ref}"
    
    except ImportError:
        metadata['details'].append("PIL not available")
    except Exception as e:
        metadata['details'].append(f"Error: {str(e)}")
    
    return metadata


def extract_document_info(filepath: str) -> dict:
    """Extract document-specific properties from Office and PDF files"""
    doc_info = {'type': 'Unknown'}
    ext = get_file_extension(filepath).lower()
    
    try:
        if ext in ['pptx', 'docx', 'xlsx']:
            from zipfile import ZipFile
            with ZipFile(filepath, 'r') as zf:
                # Read core.xml for document properties
                try:
                    core_xml = zf.read('docProps/core.xml').decode('utf-8', errors='ignore')
                    import xml.etree.ElementTree as ET
                    root = ET.fromstring(core_xml)
                    ns = {'dc': 'http://purl.org/dc/elements/1.1/', 
                          'cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties'}
                    
                    title = root.find('.//dc:title', ns)
                    if title is not None and title.text:
                        doc_info['title'] = title.text
                    
                    creator = root.find('.//dc:creator', ns)
                    if creator is not None and creator.text:
                        doc_info['author'] = creator.text
                    
                    created = root.find('.//dc:created', ns)
                    if created is not None and created.text:
                        doc_info['created'] = created.text
                    
                    modified = root.find('.//cp:lastModifiedBy', ns)
                    if modified is not None and modified.text:
                        doc_info['last_modified_by'] = modified.text
                except:
                    pass
                
                # Count slides for PPTX
                if ext == 'pptx':
                    try:
                        slide_count = len([f for f in zf.namelist() if f.startswith('ppt/slides/slide')])
                        doc_info['slide_count'] = slide_count
                        doc_info['type'] = 'PowerPoint Presentation'
                    except:
                        doc_info['type'] = 'PowerPoint Presentation'
                elif ext == 'docx':
                    doc_info['type'] = 'Word Document'
                elif ext == 'xlsx':
                    doc_info['type'] = 'Excel Spreadsheet'
                    
        elif ext == 'pdf':
            with open(filepath, 'rb') as f:
                header = f.read(8)
                if header.startswith(b'%PDF-'):
                    doc_info['type'] = 'PDF Document'
                    content = f.read(5000).decode('latin-1', errors='ignore')
                    if '/Title' in content:
                        title_match = re.search(r'/Title\s*\((.*?)\)', content)
                        if title_match:
                            doc_info['title'] = title_match.group(1)
                            
    except Exception as e:
        doc_info['note'] = f"Could not extract details: {str(e)}"
    
    return doc_info


def detect_image_manipulation(filepath: str) -> dict:
    result = {
        'manipulated': False,
        'confidence': 'low',
        'indicators': [],
        'techniques_used': []
    }
    
    ext = get_file_extension(filepath)
    
    if ext not in ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp']:
        result['indicators'].append(f"Not applicable for {ext.upper()}")
        return result
    
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
        
        result['techniques_used'].append('Software analysis')
        software_markers = [
            (b'Adobe Photoshop', 'Adobe Photoshop'),
            (b'Adobe Lightroom', 'Adobe Lightroom'),
            (b'GIMP', 'GIMP'),
            (b'Paint.NET', 'Paint.NET'),
        ]
        
        for marker, name in software_markers:
            if marker in data:
                result['indicators'].append(f"Edited with {name}")
                result['manipulated'] = True
                result['confidence'] = 'high'
        
        # JPEG specific checks
        if ext in ['jpg', 'jpeg']:
            result['techniques_used'].append('JPEG analysis')
            quality_markers = data.count(b'\xFF\xDB')
            if quality_markers > 1:
                result['indicators'].append(f"Multiple quantization tables ({quality_markers})")
                result['confidence'] = 'medium'
        
        # Entropy analysis
        result['techniques_used'].append('Entropy analysis')
        try:
            from collections import Counter
            byte_counts = Counter(data[:8192])
            total = len(data[:8192])
            entropy = 0
            for count in byte_counts.values():
                p = count / total
                if p > 0:
                    entropy -= p * (p.bit_length() - 1)
            entropy = (entropy / 8.0) * 100
            
            if entropy > 90:
                result['indicators'].append(f"High entropy ({entropy:.1f}%)")
            elif entropy < 30:
                result['indicators'].append(f"Low entropy ({entropy:.1f}%)")
        except:
            pass
        
        # Check dimensions
        try:
            from PIL import Image
            with Image.open(filepath) as img:
                if img.width % 2 != 0 or img.height % 2 != 0:
                    result['indicators'].append(f"Odd dimensions ({img.width}x{img.height})")
                    if result['confidence'] != 'high':
                        result['confidence'] = 'medium'
        except:
            pass
        
        if result['manipulated'] or result['confidence'] == 'high':
            result['manipulated'] = True
    
    except Exception as e:
        result['indicators'].append(f"Error: {str(e)}")
    
    return result


def analyze_document(filepath: str) -> dict:
    analysis = {
        'filepath': filepath,
        'filename': os.path.basename(filepath),
        'extension': get_file_extension(filepath),
        'size_bytes': os.path.getsize(filepath),
        'sha256': None,
        'signature': None,
        'exif': None,
        'document_info': {},
        'manipulation': None,
        'summary': [],
        'risk_level': 'low',
        'authenticity_score': 100,
        'authentication_status': 'AUTHENTICATED',
        'negative_flags': []
    }
    
    # Calculate SHA-256
    try:
        h = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                h.update(chunk)
        analysis['sha256'] = h.hexdigest()
    except Exception as e:
        analysis['summary'].append(f"Hash error: {str(e)}")
    
    # Extract document-specific information
    analysis['document_info'] = extract_document_info(filepath)
    
    auth_score = 100
    negative_flags = []
    
    # 1. File Signature Analysis
    analysis['signature'] = verify_file_signature(filepath)
    if not analysis['signature']['signature_matches']:
        analysis['risk_level'] = 'high'
        analysis['summary'].append("SIGNATURE MISMATCH: File type may be disguised")
        auth_score -= 50
        negative_flags.append("Signature mismatch")
    else:
        analysis['summary'].append("Signature verified")
    
    # 2. EXIF Metadata Analysis (for images)
    analysis['exif'] = extract_exif_metadata(filepath)
    if analysis['exif'].get('found'):
        analysis['summary'].append("EXIF metadata found")
        if analysis['exif'].get('gps_latitude'):
            analysis['risk_level'] = 'medium'
            analysis['summary'].append("GPS location data present")
            auth_score -= 10
            negative_flags.append("GPS data present")
        if analysis['exif'].get('software'):
            analysis['risk_level'] = 'high'
            analysis['summary'].append(f"Edited with: {analysis['exif']['software']}")
            auth_score -= 30
            negative_flags.append(f"Edited with {analysis['exif']['software']}")
    else:
        analysis['summary'].append("No EXIF data")
    
    # 3. Manipulation Detection (for images)
    if analysis['extension'] in ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp']:
        analysis['manipulation'] = detect_image_manipulation(filepath)
        manip = analysis['manipulation']
        
        if manip.get('manipulated'):
            analysis['risk_level'] = 'high'
            analysis['summary'].append("MANIPULATION DETECTED")
            auth_score -= 40
            negative_flags.append("Manipulation detected")
        else:
            analysis['summary'].append("No manipulation detected")
        
        if manip.get('confidence') == 'high':
            auth_score -= 20
        elif manip.get('confidence') == 'medium':
            auth_score -= 10
    else:
        analysis['manipulation'] = {'manipulated': False, 'indicators': ['N/A for document files']}
    
    # Calculate final score
    analysis['authenticity_score'] = max(0, min(100, auth_score))
    
    # Determine authentication status
    if analysis['authenticity_score'] >= 80:
        analysis['authentication_status'] = 'AUTHENTICATED'
    elif analysis['authenticity_score'] >= 50:
        analysis['authentication_status'] = 'SUSPICIOUS'
    else:
        analysis['authentication_status'] = 'NOT AUTHENTICATED'
    
    # Override risk level based on score
    if analysis['authenticity_score'] < 50:
        analysis['risk_level'] = 'high'
    elif analysis['authenticity_score'] < 80:
        analysis['risk_level'] = 'medium'
    
    analysis['negative_flags'] = negative_flags
    
    return analysis

