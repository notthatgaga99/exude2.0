"""Authentication Service - Realistic microservices example with vulnerabilities."""

from flask import Flask, request, jsonify, session
import jwt
import hashlib
import sqlite3
from functools import wraps
import os

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'hardcoded-secret-key-change-me')

# Database connection
DB_PATH = 'users.db'

def init_db():
    """Initialize database."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password_hash TEXT,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    ''')
    conn.commit()
    conn.close()

def hash_password(password):
    """Hash password using MD5 (VULNERABLE - should use bcrypt)."""
    return hashlib.md5(password.encode()).hexdigest()

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register new user - VULNERABLE: SQL Injection, weak hashing."""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    email = data.get('email')
    
    # VULNERABILITY 1: SQL Injection (Line 45)
    # User input directly interpolated into SQL query
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"INSERT INTO users (username, password_hash, email) VALUES ('{username}', '{hash_password(password)}', '{email}')"
    cursor.execute(query)  # SQL Injection vulnerability
    conn.commit()
    conn.close()
    
    return jsonify({'message': 'User registered successfully'}), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login endpoint - VULNERABLE: SQL Injection, JWT flaws."""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    # VULNERABILITY 2: SQL Injection (Line 58)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{hash_password(password)}'"
    cursor.execute(query)  # SQL Injection vulnerability
    user = cursor.fetchone()
    conn.close()
    
    if user:
        # VULNERABILITY 3: JWT Algorithm Confusion (Line 65)
        # Using 'none' algorithm and hardcoded secret
        token = jwt.encode(
            {'user_id': user[0], 'username': user[1], 'role': user[4]},
            app.secret_key,  # Hardcoded secret
            algorithm='HS256'  # Could be manipulated to 'none'
        )
        session['user_id'] = user[0]
        return jsonify({'token': token}), 200
    
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/api/auth/profile/<user_id>', methods=['GET'])
def get_profile(user_id):
    """Get user profile - VULNERABLE: IDOR (Insecure Direct Object Reference)."""
    # VULNERABILITY 4: IDOR (Line 78)
    # No authorization check - any user can access any profile
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"
    cursor.execute(query)  # Also SQL Injection
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return jsonify({
            'id': user[0],
            'username': user[1],
            'email': user[2],
            'role': user[3]
        }), 200
    
    return jsonify({'error': 'User not found'}), 404

@app.route('/api/auth/admin/users', methods=['GET'])
def list_users():
    """List all users - VULNERABLE: Missing authorization."""
    # VULNERABILITY 5: Missing Authorization (Line 96)
    # No check if user is admin
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM users")
    users = cursor.fetchall()
    conn.close()
    
    return jsonify([{
        'id': u[0],
        'username': u[1],
        'email': u[2],
        'role': u[3]
    } for u in users]), 200

if __name__ == '__main__':
    init_db()
    app.run(debug=True)  # VULNERABILITY 6: Debug mode in production

