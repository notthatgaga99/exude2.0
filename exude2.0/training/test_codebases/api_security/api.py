"""
API Security Vulnerabilities Test Codebase
Focuses on API-specific security issues
"""

from flask import Flask, request, jsonify
import jwt
import hashlib
import time

app = Flask(__name__)

# VULN: Weak JWT secret
JWT_SECRET = "secret"  # Should be strong, random

# VULN: No rate limiting
# VULN: No authentication on some endpoints
# VULN: Information disclosure in error messages

@app.route('/api/users/<user_id>', methods=['GET'])
def get_user(user_id):
    """VULN: IDOR (Insecure Direct Object Reference), Information Disclosure"""
    # No authorization check - any user can access any other user's data
    user_data = {
        "id": user_id,
        "email": f"user{user_id}@example.com",
        "password_hash": "abc123",  # VULN: Should not expose password hash
        "ssn": "123-45-6789",  # VULN: PII exposure
        "credit_card": "1234-5678-9012-3456"  # VULN: Sensitive data exposure
    }
    return jsonify(user_data)

@app.route('/api/login', methods=['POST'])
def login():
    """VULN: Weak JWT, No expiration, Predictable tokens"""
    username = request.json.get('username')
    password = request.json.get('password')
    
    # Weak token generation
    token = jwt.encode(
        {"user": username, "iat": int(time.time())},
        JWT_SECRET,
        algorithm="HS256"
    )  # VULN: No expiration, weak secret
    
    return jsonify({"token": token})

@app.route('/api/admin/users', methods=['GET'])
def admin_list_users():
    """VULN: Broken Access Control - No admin check"""
    # No admin verification
    users = [{"id": i, "email": f"user{i}@example.com"} for i in range(100)]
    return jsonify(users)  # VULN: Anyone can access admin endpoint

@app.route('/api/reset-password', methods=['POST'])
def reset_password():
    """VULN: Weak password reset, Information disclosure"""
    email = request.json.get('email')
    
    # Information disclosure - reveals if email exists
    if email_exists(email):
        return jsonify({"message": "Password reset email sent"})
    else:
        return jsonify({"error": "Email not found"}), 404  # VULN: Email enumeration

@app.route('/api/search', methods=['GET'])
def search():
    """VULN: NoSQL Injection"""
    query = request.args.get('q')
    # NoSQL injection vulnerability
    search_query = {"username": {"$regex": query}}  # VULN: NoSQL injection
    return jsonify({"results": []})

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """VULN: Unrestricted file upload, XXE"""
    file = request.files['file']
    # No file type validation
    # No size limit
    # No sanitization
    return jsonify({"status": "uploaded"})

def email_exists(email):
    """Dummy function"""
    return True




