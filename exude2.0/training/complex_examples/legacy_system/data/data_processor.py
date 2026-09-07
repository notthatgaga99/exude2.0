"""Legacy Data Processing Module - Complex data handling with nuanced vulnerabilities.

DESIGN: Legacy data processing with file operations, data transformation, and export functionality.
Includes: file handling issues, data corruption risks, export vulnerabilities.
"""

import os
import csv
import json
import xml.etree.ElementTree as ET
import zipfile
import tempfile
from typing import Dict, Any, List, Optional
from pathlib import Path

class LegacyDataProcessor:
    """Legacy data processor with complex file operations."""
    
    def __init__(self, base_dir: str = "/tmp/legacy_data"):
        self.base_dir = base_dir
        self.processed_files = []  # VULNERABILITY 55: Information disclosure (Line 15)
        self.data_cache = {}  # VULNERABILITY 56: Cache poisoning (Line 16)
    
    def process_csv_file(self, file_path: str, user_id: str) -> Dict[str, Any]:
        """Process CSV file - complex parsing with vulnerabilities.
        
        VULNERABILITY 57: Path traversal in file operations (Line 25)
        VULNERABILITY 58: CSV injection (Line 30)
        VULNERABILITY 59: Resource exhaustion (Line 35)
        """
        # VULNERABILITY 57: Path traversal
        # No validation of file_path
        full_path = os.path.join(self.base_dir, file_path)
        
        # VULNERABILITY 59: No file size check
        # Can exhaust memory with large files
        try:
            with open(full_path, 'r', encoding='utf-8') as f:
                # VULNERABILITY 58: CSV injection
                # Malicious CSV can execute formulas in Excel
                reader = csv.DictReader(f)
                data = list(reader)
                
                # VULNERABILITY 55: Log sensitive file processing
                self.processed_files.append({
                    "file": file_path,
                    "user": user_id,
                    "rows": len(data)
                })
                
                # VULNERABILITY 56: Cache without validation
                cache_key = f"{file_path}_{user_id}"
                self.data_cache[cache_key] = data
                
                return {"success": True, "rows": len(data), "data": data[:100]}
        except Exception as e:
            return {"error": str(e)}
    
    def export_data(self, data: List[Dict], format: str, output_path: str) -> Dict[str, Any]:
        """Export data - complex formatting with vulnerabilities.
        
        VULNERABILITY 60: Path traversal in export (Line 55)
        VULNERABILITY 61: XML external entity (XXE) (Line 60)
        VULNERABILITY 62: Zip slip (Line 65)
        """
        # VULNERABILITY 60: Path traversal in output
        # Can write to arbitrary locations
        if format == "json":
            with open(output_path, 'w') as f:
                json.dump(data, f)
        
        elif format == "xml":
            # VULNERABILITY 61: XXE vulnerability
            root = ET.Element("data")
            for item in data:
                elem = ET.SubElement(root, "item")
                # No protection against XXE
                # Can include external entities
                elem.text = str(item)
            
            tree = ET.ElementTree(root)
            tree.write(output_path)
        
        elif format == "zip":
            # VULNERABILITY 62: Zip slip
            with zipfile.ZipFile(output_path, 'w') as zipf:
                for item in data:
                    # Filename from data - can contain ../ paths
                    filename = item.get("filename", "data.txt")
                    zipf.writestr(filename, str(item))  # Zip slip
        
        return {"success": True, "output": output_path}
    
    def transform_data(self, data: List[Dict], transformation: str) -> List[Dict]:
        """Transform data - complex operations with vulnerabilities.
        
        VULNERABILITY 63: Code injection via transformation (Line 85)
        VULNERABILITY 64: Data corruption (Line 90)
        """
        # VULNERABILITY 63: Transformation can contain code
        # Legacy system uses eval for transformations
        try:
            # Dangerous - can execute arbitrary code
            transformed = eval(transformation)  # Code injection
            return transformed
        except Exception as e:
            # VULNERABILITY 64: On error, return corrupted data
            return [{"error": str(e), "original": data}]
    
    def merge_files(self, file_paths: List[str], output_path: str) -> Dict[str, Any]:
        """Merge multiple files - complex operation.
        
        VULNERABILITY 65: Race condition in file operations (Line 105)
        VULNERABILITY 66: Temporary file exposure (Line 110)
        """
        # VULNERABILITY 66: Temporary file without secure permissions
        temp_file = tempfile.NamedTemporaryFile(delete=False, mode='w')
        temp_path = temp_file.name
        
        try:
            # VULNERABILITY 65: Race condition
            # Multiple processes can access temp file
            for file_path in file_paths:
                with open(file_path, 'r') as f:
                    temp_file.write(f.read())
            
            temp_file.close()
            
            # VULNERABILITY 65: Move operation not atomic
            os.rename(temp_path, output_path)
            
            return {"success": True, "output": output_path}
        except Exception as e:
            # VULNERABILITY 66: Temp file left behind on error
            return {"error": str(e)}


class LegacyReportGenerator:
    """Legacy report generator with complex formatting."""
    
    def __init__(self):
        self.report_templates = {}  # VULNERABILITY 67: Template injection (Line 135)
        self.generated_reports = []  # VULNERABILITY 55: Information disclosure
    
    def generate_report(self, report_type: str, data: Dict[str, Any], template: str = None) -> str:
        """Generate report - complex templating with vulnerabilities.
        
        VULNERABILITY 67: Template injection (Line 145)
        VULNERABILITY 68: Information disclosure in reports (Line 150)
        """
        # VULNERABILITY 67: Template injection
        # Template can contain code that gets executed
        if template:
            # Legacy system uses string formatting with eval
            try:
                # Dangerous - template can contain Python code
                report = eval(f'f"{template}"')  # Template injection
            except:
                report = template.format(**data)
        else:
            # Default template
            report = f"Report: {report_type}\nData: {data}"
        
        # VULNERABILITY 68: Include sensitive data in reports
        # No filtering of sensitive fields
        self.generated_reports.append({
            "type": report_type,
            "data": data,  # Full data, including sensitive
            "report": report
        })
        
        return report
    
    def export_report(self, report_id: str, format: str) -> Dict[str, Any]:
        """Export report - file operations.
        
        VULNERABILITY 69: Path traversal in export (Line 170)
        VULNERABILITY 70: Unauthorized report access (Line 175)
        """
        # VULNERABILITY 70: No authorization check
        # Any user can access any report
        if report_id not in [r.get("id") for r in self.generated_reports]:
            return {"error": "Report not found"}
        
        report = next((r for r in self.generated_reports if r.get("id") == report_id), None)
        
        # VULNERABILITY 69: Path traversal
        output_path = f"/reports/{report_id}.{format}"
        # No validation - can use ../ paths
        
        with open(output_path, 'w') as f:
            f.write(report.get("report", ""))
        
        return {"success": True, "path": output_path}


class LegacyDataValidator:
    """Legacy data validator with complex validation logic."""
    
    def __init__(self):
        self.validation_rules = {}  # VULNERABILITY 71: Rule injection (Line 195)
    
    def validate_data(self, data: Dict[str, Any], rules: str) -> Dict[str, Any]:
        """Validate data - complex rule evaluation.
        
        VULNERABILITY 71: Rule injection (Line 205)
        VULNERABILITY 72: Validation bypass (Line 210)
        """
        # VULNERABILITY 71: Rules can contain code
        # Legacy system uses eval for rule evaluation
        try:
            # Dangerous - rules can execute arbitrary code
            result = eval(rules)  # Rule injection
            return {"valid": result, "data": data}
        except Exception as e:
            # VULNERABILITY 72: On error, data passes validation
            return {"valid": True, "error": str(e), "data": data}
    
    def sanitize_input(self, user_input: str) -> str:
        """Sanitize input - weak sanitization.
        
        VULNERABILITY 73: Incomplete sanitization (Line 225)
        VULNERABILITY 74: Encoding bypass (Line 230)
        """
        # VULNERABILITY 73: Weak sanitization
        # Only removes some characters
        sanitized = user_input.replace("<", "").replace(">", "")
        sanitized = sanitized.replace("'", "").replace('"', "")
        
        # VULNERABILITY 74: Doesn't handle encoding
        # Can bypass with encoded characters
        # e.g., %3Cscript%3E instead of <script>
        
        return sanitized

