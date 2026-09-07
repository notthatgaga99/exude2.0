"""Data Processing Service - Complex data handling vulnerabilities.

Vulnerabilities:
- Insecure deserialization
- XXE (XML External Entity)
- SSRF (Server-Side Request Forgery)
- Insecure file upload
- Data exposure
"""

import pickle
import xml.etree.ElementTree as ET
import requests
import os
from flask import Flask, request, jsonify, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)

UPLOAD_FOLDER = "/tmp/uploads"
ALLOWED_EXTENSIONS = {".txt", ".json", ".xml", ".csv"}

@app.route("/process_data", methods=["POST"])
def process_data():
    """Data processing - insecure deserialization."""
    data_format = request.form.get("format", "json")
    data = request.form.get("data")
    
    if data_format == "pickle":
        # Insecure deserialization - pickle can execute arbitrary code
        try:
            deserialized = pickle.loads(data.encode())
            return jsonify({"processed": str(deserialized)})
        except Exception as e:
            return jsonify({"error": str(e)}), 400
    
    elif data_format == "json":
        import json
        try:
            parsed = json.loads(data)
            return jsonify({"processed": parsed})
        except Exception as e:
            return jsonify({"error": str(e)}), 400
    
    return jsonify({"error": "Unsupported format"}), 400

@app.route("/parse_xml", methods=["POST"])
def parse_xml():
    """XML parsing - XXE vulnerability."""
    xml_data = request.data
    
    try:
        # XXE vulnerability - doesn't disable external entities
        # Can read local files, make network requests
        tree = ET.parse(xml_data)
        root = tree.getroot()
        
        # Process XML
        result = {}
        for child in root:
            result[child.tag] = child.text
        
        return jsonify({"parsed": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/fetch_url", methods=["POST"])
def fetch_url():
    """URL fetching - SSRF vulnerability."""
    url = request.json.get("url")
    
    # SSRF vulnerability - no URL validation
    # Can access internal services, localhost, file://, etc.
    
    try:
        # Missing: URL whitelist
        # Missing: URL scheme validation
        # Missing: Internal IP blocking
        
        response = requests.get(url, timeout=5)
        return jsonify({
            "url": url,
            "status_code": response.status_code,
            "content": response.text[:1000]  # Truncated
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/upload", methods=["POST"])
def upload_file():
    """File upload - insecure implementation."""
    if "file" not in request.files:
        return jsonify({"error": "No file"}), 400
    
    file = request.files["file"]
    filename = file.filename
    
    # Missing: File type validation
    # Missing: File size limit
    # Missing: File content validation
    # Missing: Virus scanning
    
    # Insecure - uses original filename
    # Path traversal possible
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)
    
    return jsonify({"status": "uploaded", "filepath": filepath})

@app.route("/export", methods=["GET"])
def export_data():
    """Data export - information disclosure."""
    format_type = request.args.get("format", "json")
    user_id = request.args.get("user_id")
    
    # Missing: Authentication
    # Missing: Authorization
    # Missing: Data filtering
    
    # Exposes all user data
    user_data = {
        "user_id": user_id,
        "username": "user",
        "email": "user@example.com",
        "password_hash": "hashed_password_here",  # Should never be exposed
        "api_keys": ["key1", "key2"],  # Should never be exposed
        "internal_notes": "Admin notes here"  # Should never be exposed
    }
    
    if format_type == "json":
        return jsonify(user_data)
    elif format_type == "csv":
        # CSV export - missing data sanitization
        csv_data = f"user_id,username,email\n{user_id},user,user@example.com"
        return csv_data, 200, {"Content-Type": "text/csv"}
    
    return jsonify({"error": "Unsupported format"}), 400

@app.route("/search", methods=["GET"])
def search_data():
    """Search endpoint - NoSQL injection vulnerability."""
    query = request.args.get("q", "")
    filter_type = request.args.get("filter", "all")
    
    # Missing: Input validation
    # Missing: Query sanitization
    # Missing: Rate limiting
    
    # NoSQL injection possible if using MongoDB
    # Can inject operators like $ne, $gt, $regex
    
    # Mock search
    results = [
        {"id": 1, "name": "Result 1", "data": "sensitive_data_1"},
        {"id": 2, "name": "Result 2", "data": "sensitive_data_2"}
    ]
    
    # Missing: Result filtering
    # Exposes sensitive data in search results
    
    return jsonify({"results": results})

@app.route("/backup", methods=["POST"])
def create_backup():
    """Backup creation - command injection vulnerability."""
    backup_type = request.json.get("type", "full")
    destination = request.json.get("destination", "/backups")
    
    # Missing: Authentication
    # Missing: Authorization
    # Missing: Input validation
    
    # Command injection vulnerability
    import subprocess
    command = f"backup_script.sh --type {backup_type} --dest {destination}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    
    return jsonify({
        "status": "backup_created",
        "output": result.stdout
    })

@app.route("/config", methods=["GET"])
def get_config():
    """Configuration endpoint - sensitive data exposure."""
    # Missing: Authentication
    # Missing: Authorization
    
    # Exposes sensitive configuration
    config = {
        "database_url": "postgresql://user:password@localhost/db",
        "redis_password": "redis_secret",
        "api_keys": {
            "stripe": "hardcoded-payment-key-example",
            "aws": "AKIAIOSFODNN7EXAMPLE"
        },
        "internal_endpoints": [
            "http://internal-service-1:8080",
            "http://internal-service-2:8080"
        ]
    }
    
    return jsonify(config)

if __name__ == "__main__":
    app.run(debug=False)

