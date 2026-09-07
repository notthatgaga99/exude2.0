"""
Authentication Vulnerabilities Test Codebase
Focuses on authentication and session management issues
"""

import hashlib
import time
from flask import Flask, request, session, make_response

app = Flask(__name__)
app.secret_key = "hardcoded-secret"  # VULN: Hardcoded secret

# VULN: Weak password policy
def hash_password(password):
    """VULN: MD5 hashing, no salt"""
    return hashlib.md5(password.encode()).hexdigest()

# VULN: Predictable session IDs
def generate_session_id():
    """VULN: Predictable session ID"""
    return hashlib.md5(str(time.time()).encode()).hexdigest()

@app.route('/login', methods=['POST'])
def login():
    """VULN: Multiple authentication issues"""
    username = request.form.get('username')
    password = request.form.get('password')
    
    # VULN: Timing attack - different response times
    if username == "admin":
        time.sleep(0.1)  # Slower for admin
    else:
        time.sleep(0.05)  # Faster for others
    
    # VULN: No account lockout
    # VULN: Weak password validation
    if len(password) < 3:  # Too weak
        return "Password too short"
    
    # VULN: Credential stuffing vulnerability
    stored_hash = hash_password(password)
    
    # VULN: Session fixation
    session['user_id'] = username
    session['session_id'] = generate_session_id()
    
    return "Logged in"

@app.route('/logout', methods=['POST'])
def logout():
    """VULN: Insecure logout"""
    # VULN: Session not properly invalidated
    session.pop('user_id', None)
    # Session ID still valid
    return "Logged out"

@app.route('/change-password', methods=['POST'])
def change_password():
    """VULN: Weak password change"""
    old_password = request.form.get('old_password')
    new_password = request.form.get('new_password')
    
    # VULN: No verification of old password
    # VULN: No password strength check
    # VULN: Allows same password
    return "Password changed"

@app.route('/reset-password', methods=['POST'])
def reset_password():
    """VULN: Insecure password reset"""
    email = request.form.get('email')
    token = request.form.get('token')
    
    # VULN: Weak reset token (predictable)
    expected_token = hashlib.md5(email.encode()).hexdigest()
    
    # VULN: No expiration on token
    if token == expected_token:
        return "Password reset allowed"
    return "Invalid token"

@app.route('/2fa', methods=['POST'])
def two_factor():
    """VULN: Weak 2FA implementation"""
    code = request.form.get('code')
    
    # VULN: 4-digit code (too weak)
    # VULN: No rate limiting
    # VULN: Predictable codes
    if len(code) == 4 and code.isdigit():
        return "2FA verified"
    return "Invalid code"




