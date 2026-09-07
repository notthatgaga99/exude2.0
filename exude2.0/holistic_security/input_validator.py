"""Input Validation & Sanitization - Prevents injection attacks."""

import re
import html
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, quote

logger = logging.getLogger(__name__)


class InputValidator:
    """Validates and sanitizes inputs to prevent injection attacks."""
    
    # SQL injection patterns
    SQL_INJECTION_PATTERNS = [
        r"([';])",  # Single quotes and semicolons
        r"(--|#)",  # SQL comments
        r"(/\*|\*/)",  # SQL block comments
        r"(union|select|insert|update|delete|drop|create|alter)\s+",  # SQL keywords
        r"(exec|execute|xp_|sp_)",  # SQL procedures
    ]
    
    # XSS patterns
    XSS_PATTERNS = [
        r"<script[^>]*>.*?</script>",  # Script tags
        r"javascript:",  # JavaScript protocol
        r"on\w+\s*=",  # Event handlers (onclick, onerror, etc.)
        r"<iframe[^>]*>",  # Iframe tags
        r"<object[^>]*>",  # Object tags
        r"<embed[^>]*>",  # Embed tags
    ]
    
    # Path traversal patterns
    PATH_TRAVERSAL_PATTERNS = [
        r"\.\./",  # Directory traversal
        r"\.\.\\",  # Windows directory traversal
        r"\.\.",  # Double dots
        r"/etc/passwd",  # Common file access
        r"\\windows\\system32",  # Windows system files
    ]
    
    def __init__(self):
        """Initialize input validator."""
        self.sql_patterns = [re.compile(p, re.IGNORECASE) for p in self.SQL_INJECTION_PATTERNS]
        self.xss_patterns = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in self.XSS_PATTERNS]
        self.path_patterns = [re.compile(p, re.IGNORECASE) for p in self.PATH_TRAVERSAL_PATTERNS]
    
    def sanitize_string(self, value: str, max_length: int = 10000, 
                       context: str = "general") -> str:
        """Sanitize string input with context awareness.
        
        Args:
            value: Input string
            max_length: Maximum allowed length
            context: Sanitization context (general, sql_query, html_output, url)
        
        Returns:
            Sanitized string
        """
        if not isinstance(value, str):
            return str(value)
        
        # Truncate if too long
        if len(value) > max_length:
            logger.warning(f"Input truncated from {len(value)} to {max_length} characters")
            value = value[:max_length]
        
        # Remove null bytes
        value = value.replace('\x00', '')
        
        # Context-aware sanitization
        if context == "html_output":
            # Only escape HTML for output
            value = html.escape(value)
        elif context == "sql_query":
            # For SQL queries, remove SQL injection patterns but keep quotes for legitimate use
            # Better: Use parameterized queries instead
            for pattern in self.sql_patterns[1:]:  # Skip quote removal, remove comments and keywords
                value = pattern.sub('', value)
        elif context == "url":
            # Decode URL encoding first, then validate
            try:
                value = unquote(value)
            except Exception:
                pass
        else:
            # General sanitization - be less aggressive
            # Only remove clearly malicious patterns
            for pattern in self.sql_patterns[1:]:  # Skip quote removal
                if pattern.search(value):
                    logger.warning(f"Potential SQL injection pattern detected: {value[:100]}")
                    value = pattern.sub('', value)
            
            # XSS patterns
            for pattern in self.xss_patterns:
                if pattern.search(value):
                    logger.warning(f"Potential XSS pattern detected: {value[:100]}")
                    value = pattern.sub('', value)
        
        # Always remove path traversal patterns
        for pattern in self.path_patterns:
            value = pattern.sub('', value)
        
        return value.strip()
    
    def validate_ip_address(self, ip: str) -> bool:
        """Validate IP address format.
        
        Args:
            ip: IP address string
        
        Returns:
            True if valid IP address
        """
        if not isinstance(ip, str):
            return False
        
        # IPv4 pattern
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, ip):
            parts = ip.split('.')
            return all(0 <= int(part) <= 255 for part in parts)
        
        # IPv6 pattern (simplified)
        ipv6_pattern = r'^([0-9a-fA-F]{0,4}:){7}[0-9a-fA-F]{0,4}$'
        if re.match(ipv6_pattern, ip):
            return True
        
        return False
    
    def validate_url(self, url: str) -> bool:
        """Validate URL format.
        
        Args:
            url: URL string
        
        Returns:
            True if valid URL
        """
        if not isinstance(url, str):
            return False
        
        # Basic URL pattern
        url_pattern = r'^https?://[^\s/$.?#].[^\s]*$'
        return bool(re.match(url_pattern, url))
    
    def sanitize_log_entry(self, log_data: Dict[str, Any], 
                          context: str = "general") -> Dict[str, Any]:
        """Sanitize log entry data with context awareness.
        
        Args:
            log_data: Raw log data
            context: Sanitization context
        
        Returns:
            Sanitized log data
        """
        sanitized = {}
        
        for key, value in log_data.items():
            # Determine context based on field name
            field_context = context
            if "url" in key.lower() or "uri" in key.lower():
                field_context = "url"
            elif "html" in key.lower() or "content" in key.lower():
                field_context = "html_output"
            elif "query" in key.lower() or "sql" in key.lower():
                field_context = "sql_query"
            
            if isinstance(value, str):
                # Sanitize string values with context
                sanitized[key] = self.sanitize_string(value, context=field_context)
            elif isinstance(value, (int, float, bool)):
                # Keep numeric and boolean values
                sanitized[key] = value
            elif isinstance(value, dict):
                # Recursively sanitize nested dicts
                sanitized[key] = self.sanitize_log_entry(value, context=field_context)
            elif isinstance(value, list):
                # Sanitize list items
                sanitized[key] = [
                    self.sanitize_string(item, context=field_context) if isinstance(item, str) else item
                    for item in value
                ]
            else:
                # Convert to string and sanitize
                sanitized[key] = self.sanitize_string(str(value), context=field_context)
        
        return sanitized
    
    def validate_query_parameters(self, query: str) -> bool:
        """Validate query parameters for SQL injection.
        
        Args:
            query: Query string
        
        Returns:
            True if query appears safe
        """
        if not isinstance(query, str):
            return False
        
        # Check for SQL injection patterns
        for pattern in self.sql_patterns:
            if pattern.search(query):
                logger.warning(f"Potential SQL injection detected in query: {query[:100]}")
                return False
        
        return True
    
    def detect_attack_pattern(self, log_data: Dict[str, Any]) -> Optional[str]:
        """Detect attack patterns in log data.
        
        Args:
            log_data: Log data
        
        Returns:
            Attack type if detected, None otherwise
        """
        # Check all string fields
        for key, value in log_data.items():
            if isinstance(value, str):
                # Check for SQL injection
                for pattern in self.sql_patterns:
                    if pattern.search(value):
                        return "sql_injection"
                
                # Check for XSS
                for pattern in self.xss_patterns:
                    if pattern.search(value):
                        return "xss"
                
                # Check for path traversal
                for pattern in self.path_patterns:
                    if pattern.search(value):
                        return "path_traversal"
        
        return None


class SafeLogParser:
    """Safe log parser with validation and sanitization."""
    
    def __init__(self, validator: InputValidator = None):
        """Initialize safe log parser.
        
        Args:
            validator: Input validator instance
        """
        self.validator = validator or InputValidator()
    
    def parse_safe(self, log_type: str, log_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Safely parse log with validation.
        
        Args:
            log_type: Log type
            log_data: Raw log data
        
        Returns:
            Parsed log or None if invalid
        """
        try:
            # Detect attack patterns
            attack_type = self.validator.detect_attack_pattern(log_data)
            if attack_type:
                logger.warning(f"Attack pattern detected: {attack_type} in log type: {log_type}")
                # Still parse but flag it
            
            # Sanitize log data
            sanitized = self.validator.sanitize_log_entry(log_data)
            
            # Add security metadata
            sanitized["_security"] = {
                "attack_detected": attack_type,
                "sanitized": True,
                "original_keys": list(log_data.keys())
            }
            
            return sanitized
            
        except Exception as e:
            logger.error(f"Error parsing log safely: {e}")
            return None

