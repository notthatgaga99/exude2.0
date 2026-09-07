"""
Edge Case: API design vulnerabilities
"""
from flask import Flask, request

app = Flask(__name__)

@app.route('/api/user/<user_id>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def user_endpoint(user_id):
    """VULN: IDOR - no authorization check"""
    # No check if user can access this data
    user_data = get_user_data(user_id)
    return user_data

@app.route('/api/admin', methods=['GET'])
def admin_endpoint():
    """VULN: No authentication"""
    # Should require admin authentication
    return admin_panel()

@app.route('/api/search', methods=['GET'])
def search_endpoint():
    """VULN: No rate limiting"""
    query = request.args.get('q', '')
    # Could be abused for DoS
    results = expensive_search(query)
    return results

@app.route('/api/upload', methods=['POST'])
def upload_endpoint():
    """VULN: No file validation"""
    file = request.files['file']
    # No size limit, no type validation
    file.save(f'/uploads/{file.filename}')
    return {'status': 'ok'}
