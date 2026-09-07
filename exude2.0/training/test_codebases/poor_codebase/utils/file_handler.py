"""File handling utilities - Poor security practices.

Vulnerabilities:
- Path traversal
- Arbitrary file read/write
- Missing authorization
- Insecure file operations
"""

import os
import shutil
from pathlib import Path
from flask import Flask, request, send_file, jsonify

app = Flask(__name__)

UPLOAD_DIR = "/uploads"
ALLOWED_EXTENSIONS = {".txt", ".pdf", ".doc"}

@app.route("/upload", methods=["POST"])
def upload_file():
    """File upload with path traversal vulnerability."""
    file = request.files.get("file")
    filename = request.form.get("filename", file.filename if file else "")
    
    # Path traversal vulnerability - no sanitization
    file_path = os.path.join(UPLOAD_DIR, filename)
    
    # No file type validation
    # No size limit
    # No authorization check
    
    file.save(file_path)
    
    return jsonify({"status": "uploaded", "path": file_path})

@app.route("/download", methods=["GET"])
def download_file():
    """File download with path traversal vulnerability."""
    filename = request.args.get("file")
    
    # Path traversal vulnerability
    file_path = os.path.join(UPLOAD_DIR, filename)
    
    # No authorization check
    # No path validation
    
    if os.path.exists(file_path):
        return send_file(file_path)
    
    return jsonify({"error": "File not found"}), 404

@app.route("/delete", methods=["POST"])
def delete_file():
    """File deletion with path traversal vulnerability."""
    filename = request.form.get("filename")
    
    # Path traversal vulnerability
    file_path = os.path.join(UPLOAD_DIR, filename)
    
    # No authorization check
    # Dangerous - can delete any file
    
    if os.path.exists(file_path):
        os.remove(file_path)
        return jsonify({"status": "deleted"})
    
    return jsonify({"error": "File not found"}), 404

@app.route("/read", methods=["GET"])
def read_file():
    """File read with path traversal vulnerability."""
    filepath = request.args.get("path")
    
    # Path traversal vulnerability - can read any file
    # No authorization check
    
    try:
        with open(filepath, "r") as f:
            content = f.read()
        return jsonify({"content": content})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/copy", methods=["POST"])
def copy_file():
    """File copy with path traversal vulnerability."""
    source = request.form.get("source")
    destination = request.form.get("destination")
    
    # Path traversal vulnerabilities in both source and destination
    # No authorization check
    
    try:
        shutil.copy(source, destination)
        return jsonify({"status": "copied"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/list", methods=["GET"])
def list_files():
    """List files with path traversal vulnerability."""
    directory = request.args.get("dir", UPLOAD_DIR)
    
    # Path traversal vulnerability - can list any directory
    # No authorization check
    
    try:
        files = os.listdir(directory)
        return jsonify({"files": files})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == "__main__":
    app.run(debug=True)

