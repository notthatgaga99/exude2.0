"""
Legacy Application - Python 2/3 hybrid
Contains old patterns, no type hints, minimal error handling
"""
# -*- coding: utf-8 -*-
import sys
import os
import urllib2  # Python 2 style - will fail in Python 3
import md5  # Deprecated
import cPickle  # Python 2 only

# Global variables (legacy pattern)
DB_CONN = None
SECRET_KEY = "legacy-secret-123"  # VULN: Hardcoded, no env vars

def init_db():
    """Legacy DB initialization - no connection pooling"""
    global DB_CONN
    # Old style string formatting
    conn_str = "postgresql://%s:%s@%s/%s" % (
        os.getenv('DB_USER', 'admin'),
        os.getenv('DB_PASS', 'password'),  # VULN: Default password
        os.getenv('DB_HOST', 'localhost'),
        os.getenv('DB_NAME', 'appdb')
    )
    # No error handling, no connection pooling
    return conn_str

def process_user_input(user_data):
    """Legacy input processing - no validation"""
    # Python 2 style string handling
    if type(user_data) == str:  # VULN: Should use isinstance
        # Direct eval - dangerous
        try:
            result = eval(user_data)  # VULN: Code injection
            return result
        except:
            return None
    return user_data

def legacy_auth(username, password):
    """Legacy authentication - weak hashing"""
    # MD5 hashing (deprecated and weak)
    hash_obj = md5.new()
    hash_obj.update(password)
    password_hash = hash_obj.hexdigest()  # VULN: Weak hashing
    
    # SQL injection vulnerability
    query = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (username, password_hash)
    # VULN: SQL injection, no parameterization
    
    return query

def file_operations(filename):
    """Legacy file operations - path traversal risk"""
    # No path validation
    filepath = "/data/" + filename  # VULN: Path traversal
    with open(filepath, 'r') as f:  # VULN: No validation
        return f.read()

# Legacy main
if __name__ == '__main__':
    print("Legacy application starting...")
    # No proper initialization, no error handling
