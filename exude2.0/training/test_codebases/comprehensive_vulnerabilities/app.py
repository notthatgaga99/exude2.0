"""
Comprehensive Vulnerability Test Codebase
Contains examples of ALL major vulnerability types for testing
"""

import os
import subprocess
import hashlib
import json
import pickle
import sqlite3
import requests
from flask import Flask, request, render_template_string, session
import yaml
import xml.etree.ElementTree as ET

app = Flask(__name__)
app.secret_key = "hardcoded-secret-key-12345"  # VULN: Hardcoded secret

# Database connection
DB_PATH = "users.db"

# Hardcoded credentials
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "password123"  # VULN: Hardcoded password

# API keys
STRIPE_API_KEY = "hardcoded-payment-key-example"  # VULN: Hardcoded API key
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"  # VULN: Hardcoded AWS key
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # VULN: Hardcoded secret

@app.route('/login', methods=['POST'])
def login():
    """VULN: SQL Injection, Weak Password Hashing"""
    username = request.form.get('username')
    password = request.form.get('password')
    
    # SQL Injection vulnerability
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"  # VULN: SQL Injection
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    
    if user:
        # Weak password hashing - MD5
        password_hash = hashlib.md5(password.encode()).hexdigest()  # VULN: Weak hashing
        session['user_id'] = user[0]
        return "Login successful"
    return "Login failed"

@app.route('/search')
def search():
    """VULN: XSS (Cross-Site Scripting)"""
    query = request.args.get('q', '')
    # Reflected XSS
    return f"<h1>Search results for: {query}</h1>"  # VULN: XSS - no escaping

@app.route('/profile')
def profile():
    """VULN: XSS (Stored)"""
    user_input = request.args.get('bio', '')
    # Stored XSS - would be saved to DB and displayed
    return render_template_string(f"<div>Bio: {user_input}</div>")  # VULN: XSS

@app.route('/upload', methods=['POST'])
def upload():
    """VULN: Path Traversal, Insecure File Upload"""
    file = request.files['file']
    filename = file.filename
    
    # Path Traversal vulnerability
    filepath = f"/uploads/{filename}"  # VULN: No path validation
    file.save(filepath)
    
    # Insecure file upload - no type checking
    return f"File {filename} uploaded"

@app.route('/eval', methods=['POST'])
def eval_code():
    """VULN: Code Injection"""
    code = request.form.get('code')
    # Code injection via eval
    result = eval(code)  # VULN: Code injection
    return str(result)

@app.route('/command', methods=['POST'])
def run_command():
    """VULN: Command Injection"""
    host = request.form.get('host')
    # Command injection
    result = subprocess.run(f"ping {host}", shell=True, capture_output=True)  # VULN: Command injection
    return result.stdout.decode()

@app.route('/ssrf', methods=['POST'])
def fetch_url():
    """VULN: SSRF (Server-Side Request Forgery)"""
    url = request.form.get('url')
    # SSRF - no URL validation
    response = requests.get(url)  # VULN: SSRF
    return response.text

@app.route('/deserialize', methods=['POST'])
def deserialize_data():
    """VULN: Insecure Deserialization"""
    data = request.form.get('data')
    # Insecure deserialization
    obj = pickle.loads(data.encode())  # VULN: Insecure deserialization
    return str(obj)

@app.route('/xml', methods=['POST'])
def parse_xml():
    """VULN: XXE (XML External Entity)"""
    xml_data = request.form.get('xml')
    # XXE vulnerability
    tree = ET.parse(xml_data)  # VULN: XXE - no entity restrictions
    return tree.getroot().text

@app.route('/yaml', methods=['POST'])
def parse_yaml():
    """VULN: YAML Injection"""
    yaml_data = request.form.get('yaml')
    # YAML injection
    data = yaml.load(yaml_data, Loader=yaml.Loader)  # VULN: YAML injection
    return str(data)

@app.route('/auth')
def check_auth():
    """VULN: Broken Authentication, Session Fixation"""
    user_id = request.args.get('user_id')
    # Broken authentication - no proper session management
    session['user_id'] = user_id  # VULN: Session fixation
    return "Authenticated"

@app.route('/admin')
def admin_panel():
    """VULN: Broken Access Control"""
    user_id = session.get('user_id')
    # No proper authorization check
    if user_id:  # VULN: Broken access control
        return "Admin panel"
    return "Access denied"

@app.route('/crypto')
def encrypt_data():
    """VULN: Weak Cryptography"""
    data = request.form.get('data')
    # Weak encryption - DES (deprecated)
    from Crypto.Cipher import DES  # VULN: Weak crypto
    cipher = DES.new(b'12345678', DES.MODE_ECB)
    encrypted = cipher.encrypt(data.encode())
    return encrypted.hex()

@app.route('/log')
def log_data():
    """VULN: Log Injection, Information Disclosure"""
    message = request.form.get('message')
    # Log injection
    print(f"User message: {message}")  # VULN: Log injection
    # Information disclosure
    return f"Logged: {message}. Debug mode: {app.debug}"  # VULN: Info disclosure

@app.route('/redirect')
def redirect_user():
    """VULN: Open Redirect"""
    url = request.args.get('url')
    # Open redirect - no validation
    from flask import redirect
    return redirect(url)  # VULN: Open redirect

@app.route('/cors')
def cors_endpoint():
    """VULN: CORS Misconfiguration"""
    from flask import jsonify
    response = jsonify({"data": "sensitive"})
    # CORS misconfiguration - allows all origins
    response.headers['Access-Control-Allow-Origin'] = '*'  # VULN: CORS misconfig
    return response

@app.route('/headers')
def security_headers():
    """VULN: Missing Security Headers"""
    # Missing security headers
    return "Content"  # VULN: No security headers

@app.route('/rate_limit')
def rate_limit():
    """VULN: Missing Rate Limiting"""
    # No rate limiting
    return "OK"  # VULN: No rate limiting

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')  # VULN: Debug mode in production




