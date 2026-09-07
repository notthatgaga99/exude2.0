"""Secure code processing with validation and isolation."""

import re
import ast
import logging
from typing import Any, Dict, List, Optional
from pathlib import Path
from datetime import datetime
import hashlib
import json

logger = logging.getLogger(__name__)


class SecureCodeProcessor:
    """Secure code processing with validation and sanitization."""
    
    def __init__(self):
        self.max_file_size = 10 * 1024 * 1024  # 10MB limit
        self.allowed_extensions = {'.py', '.js', '.java', '.cs', '.go', '.rs', '.ts', '.jsx', '.tsx'}
        self.dangerous_patterns = [
            r'eval\s*\(',
            r'exec\s*\(',
            r'__import__\s*\(',
            r'subprocess\s*\.',
            r'os\.system\s*\(',
            r'shell\s*=\s*True',
            r'pickle\.loads',
            r'yaml\.load\s*\(',
            r'compile\s*\(',
            r'eval\s*\(',
            r'Function\s*\(',
            r'setTimeout\s*\(',
            r'setInterval\s*\(',
            r'new Function'
        ]
    
    def process_code_safely(self, code: str, file_path: str) -> Dict[str, Any]:
        """Process code with security checks."""
        # 1. Validate file
        validation = self._validate_file(file_path, code)
        if not validation["valid"]:
            return {
                "error": "File validation failed",
                "reason": validation["reason"]
            }
        
        # 2. Sanitize code
        sanitized_code = self._sanitize_code(code)
        
        # 3. Check for dangerous patterns
        dangerous = self._check_dangerous_patterns(sanitized_code)
        if dangerous:
            return {
                "error": "Dangerous patterns detected",
                "patterns": dangerous,
                "action": "BLOCKED"
            }
        
        # 4. Process safely (read-only)
        return self._process_safely(sanitized_code, file_path)
    
    def _validate_file(self, file_path: str, code: str) -> Dict[str, Any]:
        """Validate file before processing."""
        # Check extension
        path = Path(file_path)
        if path.suffix not in self.allowed_extensions:
            return {
                "valid": False,
                "reason": f"File type not allowed: {path.suffix}"
            }
        
        # Check size
        if len(code.encode('utf-8')) > self.max_file_size:
            return {
                "valid": False,
                "reason": f"File too large: {len(code)} bytes"
            }
        
        # Check for null bytes
        if '\x00' in code:
            return {
                "valid": False,
                "reason": "Null bytes detected"
            }
        
        return {"valid": True}
    
    def _sanitize_code(self, code: str) -> str:
        """Sanitize code before processing."""
        # Remove null bytes
        code = code.replace('\x00', '')
        
        # Remove control characters (except newlines and tabs)
        code = re.sub(r'[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f-\x9f]', '', code)
        
        # Limit length
        if len(code) > self.max_file_size:
            code = code[:self.max_file_size]
            logger.warning("Code truncated due to size limit")
        
        return code
    
    def _check_dangerous_patterns(self, code: str) -> List[str]:
        """Check for dangerous code patterns."""
        found = []
        
        for pattern in self.dangerous_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                found.append(pattern)
        
        return found
    
    def _process_safely(self, code: str, file_path: str) -> Dict[str, Any]:
        """Process code safely (read-only analysis)."""
        # Only parse AST (read-only)
        try:
            tree = ast.parse(code)
            
            # Extract structure only (no execution)
            structure = {
                "functions": [],
                "classes": [],
                "imports": []
            }
            
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    structure["functions"].append({
                        "name": node.name,
                        "line": node.lineno,
                        "args": [arg.arg for arg in node.args.args]
                    })
                elif isinstance(node, ast.ClassDef):
                    structure["classes"].append({
                        "name": node.name,
                        "line": node.lineno
                    })
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    structure["imports"].append({
                        "module": node.module if isinstance(node, ast.ImportFrom) else None,
                        "names": [alias.name for alias in node.names]
                    })
            
            return {
                "success": True,
                "structure": structure,
                "file_path": file_path,
                "hash": hashlib.sha256(code.encode()).hexdigest()
            }
            
        except SyntaxError as e:
            return {
                "error": "Syntax error",
                "message": str(e)
            }
        except Exception as e:
            logger.error(f"Error processing code: {e}")
            return {
                "error": "Processing error",
                "message": str(e)
            }


class CodeIsolationLayer:
    """Isolate code from LLM processing."""
    
    def __init__(self):
        self.code_store = {}  # Isolated code storage
        self.code_hashes = {}  # Hash-based references
    
    def store_code_safely(self, code: str, file_path: str) -> str:
        """Store code and return reference (not code itself)."""
        # Generate hash
        code_hash = hashlib.sha256(code.encode()).hexdigest()
        
        # Store code (isolated)
        self.code_store[code_hash] = {
            "code": code,
            "file_path": file_path,
            "timestamp": str(datetime.now()),
            "access_count": 0
        }
        
        # Return reference (not code)
        return f"CODE_REF:{code_hash}"
    
    def get_code_reference(self, code_hash: str) -> Optional[Dict[str, Any]]:
        """Get code reference (metadata only, not code)."""
        if code_hash not in self.code_store:
            return None
        
        code_data = self.code_store[code_hash]
        
        # Return metadata only (not actual code)
        return {
            "file_path": code_data["file_path"],
            "hash": code_hash,
            "size": len(code_data["code"]),
            "timestamp": code_data["timestamp"],
            "access_count": code_data["access_count"]
        }
    
    def analyze_code_safely(self, code_hash: str) -> Dict[str, Any]:
        """Analyze code without exposing it to LLM."""
        if code_hash not in self.code_store:
            return {"error": "Code not found"}
        
        code = self.code_store[code_hash]["code"]
        processor = SecureCodeProcessor()
        
        # Analyze code structure (not content)
        analysis = processor._process_safely(code, self.code_store[code_hash]["file_path"])
        
        # Update access count
        self.code_store[code_hash]["access_count"] += 1
        
        return analysis

