"""
Data Access Module
Contains data exposure vulnerabilities
"""

import sqlite3
from flask import request

def get_user_data(user_id):
    """VULN: SQL Injection, Information Disclosure"""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id={user_id}"  # VULN: SQL Injection
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    
    # VULN: Information disclosure - return all fields
    return {
        "id": user[0],
        "username": user[1],
        "email": user[2],
        "password_hash": user[3],  # VULN: Expose password hash
        "ssn": user[4],  # VULN: Expose SSN
        "credit_card": user[5]  # VULN: Expose credit card
    }

def search_users(query):
    """VULN: SQL Injection, XSS"""
    search_term = request.args.get('q', '')  # VULN: No validation
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    sql = f"SELECT * FROM users WHERE username LIKE '%{search_term}%'"  # VULN: SQL Injection
    cursor.execute(sql)
    results = cursor.fetchall()
    conn.close()
    
    # VULN: XSS - no escaping
    return f"<div>Results: {search_term}</div>"
