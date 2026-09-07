"""
Main Application - Complex Flask App
Contains multiple vulnerabilities and dependencies
"""

from flask import Flask, request, render_template_string, session
import sqlite3
import hashlib
from auth_module import authenticate_user
from payment_module import process_payment
from data_module import get_user_data

app = Flask(__name__)
app.secret_key = "hardcoded-secret-key-12345"  # VULN: Hardcoded secret

DB_PATH = "users.db"

@app.route('/login', methods=['POST'])
def login():
    """VULN: SQL Injection"""
    username = request.form.get('username')
    password = request.form.get('password')
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"  # VULN: SQL Injection
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return "Login successful"
    return "Login failed"

@app.route('/api/user/<user_id>')
def get_user(user_id):
    """VULN: SQL Injection, IDOR"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id={user_id}"  # VULN: SQL Injection, IDOR
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    return str(user)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')
