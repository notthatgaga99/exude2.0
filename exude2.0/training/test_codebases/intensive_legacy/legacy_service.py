"""
Legacy Service - Monolithic, tightly coupled
No separation of concerns, everything in one file
"""
import subprocess
import os
import sys

class LegacyService:
    """Legacy service with no proper architecture"""
    
    def __init__(self):
        self.config = {}
        self.db = None
        self.cache = {}
        # Everything initialized together - tight coupling
    
    def process_request(self, request_data):
        """Process request - no validation, no error handling"""
        # Direct command execution
        cmd = "process_data.sh " + request_data.get('input', '')  # VULN: Command injection
        result = subprocess.call(cmd, shell=True)  # VULN: Shell injection
        
        # Direct file access
        log_file = "/var/log/app/" + request_data.get('log_id', '')  # VULN: Path traversal
        with open(log_file, 'a') as f:
            f.write(str(request_data))  # VULN: No sanitization
        
        # Direct DB access mixed with business logic
        query = "INSERT INTO logs VALUES ('%s', '%s')" % (
            request_data.get('user_id', ''),
            request_data.get('action', '')
        )  # VULN: SQL injection
        
        return {"status": "ok", "result": result}
    
    def authenticate(self, username, password):
        """Legacy auth - no proper session management"""
        # Hardcoded admin credentials
        if username == "admin" and password == "admin123":  # VULN: Hardcoded credentials
            return True
        return False
    
    def get_user_data(self, user_id):
        """Get user data - no authorization check"""
        # No check if user can access this data
        query = "SELECT * FROM users WHERE id=%s" % user_id  # VULN: SQL injection, IDOR
        return query

# Global instance (legacy pattern)
service = LegacyService()
