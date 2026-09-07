"""Authentication API - Poor security practices.

This codebase demonstrates multiple security vulnerabilities:
- SQL injection
- Weak password hashing
- Session management issues
- Hardcoded secrets
- Missing input validation
"""

import hashlib
import sqlite3
from flask import Flask, request, session, jsonify

app = Flask(__name__)
app.secret_key = "hardcoded_secret_key_12345"  # Hardcoded secret

# Database connection
db = sqlite3.connect("users.db")
cursor = db.cursor()

# Hardcoded admin credentials
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"  # Weak password, hardcoded

def hash_password(password):
    """Weak password hashing - uses MD5."""
    return hashlib.md5(password.encode()).hexdigest()

@app.route("/login", methods=["POST"])
def login():
    """Login endpoint with SQL injection vulnerability."""
    username = request.form.get("username")
    password = request.form.get("password")
    
    # SQL injection vulnerability
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        session["user_id"] = user[0]
        session["username"] = username
        return jsonify({"status": "success", "message": "Logged in"})
    
    return jsonify({"status": "error", "message": "Invalid credentials"}), 401

@app.route("/register", methods=["POST"])
def register():
    """Registration endpoint with multiple vulnerabilities."""
    username = request.form.get("username")
    password = request.form.get("password")
    email = request.form.get("email")
    
    # No input validation
    # No password strength check
    # Weak password hashing
    
    hashed = hash_password(password)
    
    # SQL injection vulnerability
    query = f"INSERT INTO users (username, password, email) VALUES ('{username}', '{hashed}', '{email}')"
    cursor.execute(query)
    db.commit()
    
    return jsonify({"status": "success", "message": "User registered"})

@app.route("/admin", methods=["GET"])
def admin_panel():
    """Admin panel with weak authorization."""
    username = session.get("username")
    
    # Weak authorization check
    if username == "admin":
        return jsonify({"admin_data": "sensitive_admin_information"})
    
    return jsonify({"error": "Unauthorized"}), 403

@app.route("/user/<user_id>", methods=["GET"])
def get_user(user_id):
    """User endpoint with SQL injection."""
    # SQL injection vulnerability
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        return jsonify({
            "id": user[0],
            "username": user[1],
            "email": user[3]  # Exposes email without authorization check
        })
    
    return jsonify({"error": "User not found"}), 404

@app.route("/search", methods=["GET"])
def search_users():
    """Search endpoint with SQL injection."""
    search_term = request.args.get("q", "")
    
    # SQL injection vulnerability
    query = f"SELECT * FROM users WHERE username LIKE '%{search_term}%' OR email LIKE '%{search_term}%'"
    cursor.execute(query)
    users = cursor.fetchall()
    
    return jsonify({"users": users})

@app.route("/reset_password", methods=["POST"])
def reset_password():
    """Password reset with security issues."""
    email = request.form.get("email")
    
    # No rate limiting
    # No email validation
    # SQL injection vulnerability
    query = f"SELECT * FROM users WHERE email = '{email}'"
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        # Generate weak reset token
        import random
        token = str(random.randint(1000, 9999))  # Weak token generation
        
        # Store token in database (no expiration)
        query = f"UPDATE users SET reset_token = '{token}' WHERE email = '{email}'"
        cursor.execute(query)
        db.commit()
        
        return jsonify({"status": "success", "token": token})  # Token exposed in response
    
    return jsonify({"error": "User not found"}), 404

if __name__ == "__main__":
    app.run(debug=True)  # Debug mode enabled in production

