"""Authentication API - Almost good but subtle vulnerabilities.

This codebase looks secure but has subtle issues:
- Almost proper password hashing (but with weak parameters)
- Almost proper input validation (but missing edge cases)
- Almost proper session management (but with subtle flaws)
- Almost proper authorization (but with race conditions)
"""

import bcrypt
import sqlite3
from flask import Flask, request, session, jsonify
from functools import wraps
import re

app = Flask(__name__)
app.secret_key = "almost_secure_key_but_too_short"  # Too short, should be 32+ bytes

# Database connection with connection pooling
db = sqlite3.connect("users.db", check_same_thread=False)
cursor = db.cursor()

# Password hashing - almost good but weak rounds
def hash_password(password):
    """Password hashing with weak bcrypt rounds."""
    # Should be at least 12 rounds, using 4 (too weak)
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4))

def verify_password(password, hashed):
    """Password verification."""
    return bcrypt.checkpw(password.encode(), hashed)

def validate_username(username):
    """Username validation - almost good but missing edge cases."""
    if not username:
        return False
    
    # Missing: length check, special character validation
    # Only checks basic pattern
    if re.match(r"^[a-zA-Z0-9_]+$", username):
        return len(username) <= 50  # Missing minimum length check
    return False

def validate_email(email):
    """Email validation - almost good but weak regex."""
    # Weak email regex - doesn't catch all invalid emails
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(pattern, email))

def require_auth(f):
    """Authentication decorator - almost good but missing CSRF protection."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated_function

def require_admin(f):
    """Admin authorization - almost good but has race condition."""
    @wraps(f)
    @require_auth
    def decorated_function(*args, **kwargs):
        user_id = session.get("user_id")
        
        # Race condition: user role could change between check and use
        cursor.execute("SELECT role FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        
        if user and user[0] == "admin":
            return f(*args, **kwargs)
        
        return jsonify({"error": "Forbidden"}), 403
    return decorated_function

@app.route("/login", methods=["POST"])
def login():
    """Login endpoint - almost secure but missing rate limiting."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    
    # Input validation
    if not validate_username(username):
        return jsonify({"error": "Invalid username"}), 400
    
    # Parameterized query (good!)
    cursor.execute("SELECT id, username, password FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    
    if user and verify_password(password, user[2]):
        # Session fixation vulnerability - doesn't regenerate session ID
        session["user_id"] = user[0]
        session["username"] = user[1]
        return jsonify({"status": "success"})
    
    # Timing attack vulnerability - different response time for existing vs non-existing users
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/register", methods=["POST"])
def register():
    """Registration - almost good but missing password strength check."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    email = request.form.get("email", "")
    
    # Input validation
    if not validate_username(username):
        return jsonify({"error": "Invalid username"}), 400
    
    if not validate_email(email):
        return jsonify({"error": "Invalid email"}), 400
    
    # Missing: Password strength validation
    # Missing: Password length check
    # Missing: Common password check
    
    # Check if user exists
    cursor.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
    if cursor.fetchone():
        return jsonify({"error": "User already exists"}), 400
    
    # Hash password (weak rounds but better than MD5)
    hashed = hash_password(password)
    
    # Insert user
    cursor.execute(
        "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
        (username, hashed, email, "user")
    )
    db.commit()
    
    return jsonify({"status": "success"})

@app.route("/change_password", methods=["POST"])
@require_auth
def change_password():
    """Password change - almost good but missing old password verification."""
    user_id = session.get("user_id")
    new_password = request.form.get("new_password", "")
    
    # Missing: Old password verification
    # Missing: Password strength check
    
    hashed = hash_password(new_password)
    cursor.execute("UPDATE users SET password = ? WHERE id = ?", (hashed, user_id))
    db.commit()
    
    return jsonify({"status": "success"})

@app.route("/admin/users", methods=["GET"])
@require_admin
def list_users():
    """Admin endpoint - almost good but exposes sensitive data."""
    cursor.execute("SELECT id, username, email, role FROM users")
    users = cursor.fetchall()
    
    # Exposes email addresses without user consent
    # Should filter sensitive data
    return jsonify({"users": [{"id": u[0], "username": u[1], "email": u[2], "role": u[3]} for u in users]})

@app.route("/profile", methods=["GET"])
@require_auth
def get_profile():
    """Profile endpoint - almost good but missing authorization check."""
    user_id = session.get("user_id")
    requested_id = request.args.get("user_id", user_id)
    
    # Missing: Authorization check - users can view other users' profiles
    cursor.execute("SELECT id, username, email FROM users WHERE id = ?", (requested_id,))
    user = cursor.fetchone()
    
    if user:
        return jsonify({"id": user[0], "username": user[1], "email": user[2]})
    
    return jsonify({"error": "User not found"}), 404

@app.route("/logout", methods=["POST"])
def logout():
    """Logout - almost good but doesn't invalidate session server-side."""
    session.clear()
    # Missing: Server-side session invalidation
    # Missing: Token blacklisting if using JWT
    return jsonify({"status": "logged_out"})

if __name__ == "__main__":
    app.run(debug=False)  # Good - debug disabled

