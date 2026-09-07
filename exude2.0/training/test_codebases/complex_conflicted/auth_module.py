"""
Authentication Module
Contains authentication vulnerabilities
"""

import hashlib
from flask import session

def authenticate_user(username, password):
    """VULN: Weak password hashing"""
    # Weak MD5 hashing
    password_hash = hashlib.md5(password.encode()).hexdigest()  # VULN: Weak hashing
    return password_hash

def check_session():
    """VULN: Session fixation"""
    user_id = session.get('user_id')
    if user_id:  # VULN: No proper session validation
        return True
    return False
