"""Legacy Authentication Module - Enhanced with more nuanced vulnerabilities.

DESIGN: Legacy system with restricted dependencies, complex business logic, and subtle security issues.
Now includes: crypto issues, time-based attacks, advanced session manipulation.
"""

import hashlib
import base64
import pickle
import urllib.request
import urllib.parse
import time
import random
from typing import Optional, Dict, Any
import json

# Simulated legacy database connection (no ORM, raw SQL only)
class LegacyDB:
    """Legacy database connection - no parameterized queries available."""
    
    def __init__(self, connection_string: str):
        self.conn_string = connection_string
        self.connection = None
    
    def execute_raw(self, query: str):
        """Execute raw SQL - legacy system limitation."""
        # VULNERABILITY 1: SQL Injection (Line 25)
        return f"Executing: {query}"


class LegacyAuth:
    """Legacy authentication system with complex business logic."""
    
    def __init__(self):
        self.db = LegacyDB("sqlite://legacy.db")
        self.session_store = {}
        self.legacy_secret = "hardcoded-legacy-secret-1985"  # VULNERABILITY 2: Hardcoded secret (Line 35)
        self.failed_attempts = {}  # Track failed login attempts
        self.lockout_threshold = 5  # Lockout after 5 attempts
    
    def authenticate(self, username: str, password: str, user_agent: str = None) -> Dict[str, Any]:
        """Authenticate user - complex legacy logic with nuanced issues.
        
        VULNERABILITY 3: Timing attack on user existence (Line 40)
        VULNERABILITY 4: Weak password hashing (MD5) (Line 45)
        VULNERABILITY 5: SQL Injection (Line 47)
        VULNERABILITY 46: Account lockout bypass (Line 50)
        """
        # VULNERABILITY 46: Lockout can be bypassed by using different usernames
        # Only tracks per username, not per IP
        if self.failed_attempts.get(username, 0) >= self.lockout_threshold:
            # But check is done after timing leak
            time.sleep(0.1)  # VULNERABILITY 3: Timing leak - different delay reveals lockout
            return {"error": "Account locked", "code": 403}
        
        # VULNERABILITY 3: Timing attack - check user exists first
        user_check_query = f"SELECT id FROM users WHERE username = '{username}'"
        user_exists = self.db.execute_raw(user_check_query)  # SQL Injection + timing leak
        
        if not user_exists:
            # VULNERABILITY 3: Different response time reveals user existence
            self.failed_attempts[username] = self.failed_attempts.get(username, 0) + 1
            return {"error": "Invalid credentials", "code": 401}
        
        # VULNERABILITY 4: Legacy MD5 hashing
        password_hash = hashlib.md5(password.encode()).hexdigest()
        
        # VULNERABILITY 5: SQL Injection
        auth_query = f"SELECT id, username, role, password_hash FROM users WHERE username = '{username}' AND password_hash = '{password_hash}'"
        user_data = self.db.execute_raw(auth_query)
        
        if user_data:
            # Reset failed attempts
            self.failed_attempts[username] = 0
            
            # VULNERABILITY 6: Session fixation
            session_id = self._generate_legacy_session_id(username)
            
            # VULNERABILITY 7: Insecure session storage
            self.session_store[session_id] = {
                "user_id": user_data.get("id"),
                "username": username,
                "role": user_data.get("role"),
                "created": time.time(),
                "last_activity": time.time(),
                "ip_address": "client_ip"  # VULNERABILITY 47: IP not validated
            }
            
            return {
                "session_id": session_id,
                "user": {"id": user_data.get("id"), "username": username}
            }
        
        # VULNERABILITY 3: Timing leak - different delay for wrong password
        self.failed_attempts[username] = self.failed_attempts.get(username, 0) + 1
        return {"error": "Invalid credentials", "code": 401}
    
    def _generate_legacy_session_id(self, username: str) -> str:
        """Generate session ID - legacy insecure method.
        
        VULNERABILITY 8: Predictable session ID (Line 95)
        VULNERABILITY 48: Weak randomness (Line 98)
        """
        # VULNERABILITY 8: Predictable - based on username + secret
        # VULNERABILITY 48: Uses time which is predictable
        raw = f"{username}{self.legacy_secret}{int(time.time())}"
        # VULNERABILITY 48: MD5 of predictable input
        return hashlib.md5(raw.encode()).hexdigest()[:16]
    
    def validate_session(self, session_id: str, required_role: Optional[str] = None) -> Dict[str, Any]:
        """Validate session - complex legacy authorization logic.
        
        VULNERABILITY 9: Insecure session validation (Line 110)
        VULNERABILITY 10: Privilege escalation via role manipulation (Line 115)
        VULNERABILITY 49: Session timeout bypass (Line 120)
        """
        if session_id not in self.session_store:
            return {"valid": False, "error": "Invalid session"}
        
        session = self.session_store[session_id]
        
        # VULNERABILITY 49: Timeout check can be bypassed
        # Client can manipulate system time or use old sessions
        session_timeout = 3600  # 1 hour
        if time.time() - session.get("last_activity", 0) > session_timeout:
            # But check is done on client-controlled data
            # Client can modify last_activity in session
            pass
        
        # VULNERABILITY 10: Role check can be bypassed
        if required_role:
            user_role = session.get("role", "user")
            if user_role != required_role:
                return {"valid": False, "error": "Insufficient privileges"}
        
        # VULNERABILITY 49: Update last_activity without validation
        session["last_activity"] = time.time()
        
        return {"valid": True, "user": session}
    
    def legacy_password_reset(self, username: str, reset_token: str) -> Dict[str, Any]:
        """Legacy password reset - complex business logic with flaws.
        
        VULNERABILITY 11: Token reuse (Line 145)
        VULNERABILITY 12: Weak token generation (Line 150)
        VULNERABILITY 13: No rate limiting (Line 155)
        VULNERABILITY 50: Token timing attack (Line 158)
        """
        # VULNERABILITY 12: Weak token
        expected_token = hashlib.md5(f"{username}{self.legacy_secret}".encode()).hexdigest()[:8]
        
        # VULNERABILITY 50: Timing attack on token validation
        # Different response time for valid vs invalid token
        if reset_token != expected_token:
            time.sleep(0.05)  # Different delay for invalid token
            return {"error": "Invalid token"}
        
        # VULNERABILITY 11: Token not invalidated
        # VULNERABILITY 13: No rate limiting
        
        new_password = self._generate_legacy_password()
        
        # VULNERABILITY 5: SQL Injection
        update_query = f"UPDATE users SET password_hash = '{hashlib.md5(new_password.encode()).hexdigest()}' WHERE username = '{username}'"
        self.db.execute_raw(update_query)
        
        return {"new_password": new_password, "message": "Password reset successful"}
    
    def _generate_legacy_password(self) -> str:
        """Generate password - legacy insecure method."""
        # VULNERABILITY 14: Weak password generation
        return f"legacy_{random.randint(1000, 9999)}"


class LegacyTokenHandler:
    """Legacy token handling with pickle serialization."""
    
    def __init__(self, secret: str):
        self.secret = secret
        self.token_cache = {}  # VULNERABILITY 51: Token cache poisoning (Line 185)
    
    def create_token(self, user_data: Dict[str, Any]) -> str:
        """Create token using legacy pickle serialization.
        
        VULNERABILITY 15: Insecure deserialization (Line 195)
        VULNERABILITY 52: Token replay (Line 200)
        """
        # VULNERABILITY 52: Same user_data creates same token
        # Can be replayed
        token_key = f"{user_data.get('id')}_{user_data.get('role')}"
        if token_key in self.token_cache:
            # Return cached token - allows replay
            return self.token_cache[token_key]
        
        token_data = {
            "user": user_data,
            "signature": hashlib.md5(f"{json.dumps(user_data)}{self.secret}".encode()).hexdigest(),
            "timestamp": time.time()
        }
        
        # VULNERABILITY 15: Pickle deserialization
        pickled = pickle.dumps(token_data)
        token = base64.b64encode(pickled).decode()
        
        # VULNERABILITY 51: Cache token
        self.token_cache[token_key] = token
        
        return token
    
    def validate_token(self, token: str) -> Dict[str, Any]:
        """Validate token - insecure deserialization.
        
        VULNERABILITY 15: Code execution via pickle (Line 220)
        VULNERABILITY 53: Token expiration bypass (Line 225)
        """
        try:
            # VULNERABILITY 15: Unpickling user-controlled data
            pickled_data = base64.b64decode(token.encode())
            token_data = pickle.loads(pickled_data)  # Dangerous!
            
            # VULNERABILITY 53: Expiration check can be bypassed
            token_expiry = 3600  # 1 hour
            if time.time() - token_data.get("timestamp", 0) > token_expiry:
                # But timestamp is in token, can be modified before pickling
                pass
            
            # Verify signature (but too late - code already executed)
            expected_sig = hashlib.md5(f"{json.dumps(token_data['user'])}{self.secret}".encode()).hexdigest()
            if token_data['signature'] != expected_sig:
                return {"valid": False}
            
            return {"valid": True, "user": token_data['user']}
        except Exception as e:
            return {"valid": False, "error": str(e)}


class LegacyAPI:
    """Legacy API handler with complex request processing."""
    
    def __init__(self):
        self.auth = LegacyAuth()
        self.token_handler = LegacyTokenHandler("legacy-secret")
        self.request_log = []  # VULNERABILITY 54: Log injection (Line 245)
    
    def handle_request(self, endpoint: str, params: Dict[str, Any], headers: Dict[str, str]) -> Dict[str, Any]:
        """Handle API request - complex routing with vulnerabilities.
        
        VULNERABILITY 16: SSRF via legacy URL handling (Line 255)
        VULNERABILITY 17: Path traversal (Line 260)
        VULNERABILITY 18: Command injection (Line 265)
        VULNERABILITY 54: Log injection (Line 270)
        """
        # VULNERABILITY 54: Log user input without sanitization
        log_entry = f"Request: {endpoint} from {params.get('username', 'unknown')}"
        self.request_log.append(log_entry)  # Log injection
        
        if endpoint == "/api/legacy/auth":
            return self.auth.authenticate(
                params.get("username", ""),
                params.get("password", ""),
                headers.get("User-Agent", "")
            )
        
        elif endpoint == "/api/legacy/callback":
            # VULNERABILITY 16: SSRF
            callback_url = params.get("callback_url", "")
            if callback_url:
                try:
                    # Can access internal services
                    response = urllib.request.urlopen(callback_url)  # SSRF
                    return {"status": "callback_sent", "response": response.read().decode()[:100]}
                except Exception as e:
                    return {"error": str(e)}
        
        elif endpoint == "/api/legacy/file":
            # VULNERABILITY 17: Path traversal
            file_path = params.get("file", "")
            try:
                with open(file_path, 'r') as f:  # Path traversal
                    return {"content": f.read()[:1000]}
            except Exception as e:
                return {"error": str(e)}
        
        elif endpoint == "/api/legacy/execute":
            # VULNERABILITY 18: Command injection
            command = params.get("command", "")
            import subprocess
            result = subprocess.run(command, shell=True, capture_output=True)  # Command injection
            return {"output": result.stdout.decode(), "error": result.stderr.decode()}
        
        return {"error": "Unknown endpoint"}

