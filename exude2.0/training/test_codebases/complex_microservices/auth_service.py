"""Authentication Microservice - Complex vulnerabilities across multiple modules.

Vulnerabilities:
- JWT token manipulation
- Session hijacking
- OAuth flow issues
- API key exposure
- Rate limiting bypass
"""

import jwt
import hashlib
import time
from flask import Flask, request, jsonify, session
from functools import wraps

app = Flask(__name__)
app.secret_key = "weak_secret_key_for_jwt"  # Weak secret

# In-memory token store (should use Redis)
token_store = {}
user_sessions = {}

# Hardcoded OAuth credentials
OAUTH_CLIENT_ID = "client_12345"
OAUTH_CLIENT_SECRET = "secret_67890"
OAUTH_REDIRECT_URI = "http://localhost:8080/callback"

def generate_jwt_token(user_id, username, role):
    """Generate JWT token - vulnerable implementation."""
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600  # 1 hour
    }
    
    # Weak algorithm - should use RS256, not HS256
    # No token versioning
    # No refresh token mechanism
    token = jwt.encode(payload, app.secret_key, algorithm="HS256")
    return token

def verify_jwt_token(token):
    """Verify JWT token - vulnerable to algorithm confusion."""
    try:
        # Vulnerable: doesn't verify algorithm
        # Can be exploited with algorithm confusion attack
        payload = jwt.decode(token, app.secret_key, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except Exception as e:
        # Information leakage - exposes error details
        return {"error": str(e)}

def require_auth(f):
    """Authentication decorator - missing CSRF protection."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        
        if not token:
            return jsonify({"error": "Missing token"}), 401
        
        payload = verify_jwt_token(token)
        if not payload:
            return jsonify({"error": "Invalid token"}), 401
        
        # Missing: Token revocation check
        # Missing: Session validation
        request.user = payload
        return f(*args, **kwargs)
    return decorated_function

@app.route("/login", methods=["POST"])
def login():
    """Login endpoint - multiple vulnerabilities."""
    username = request.json.get("username")
    password = request.json.get("password")
    
    # Missing: Rate limiting
    # Missing: Account lockout
    # Missing: CAPTCHA after failed attempts
    
    # Weak password verification
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    
    # Check credentials (mock)
    if username == "admin" and password_hash == "admin_hash":
        # Generate token
        token = generate_jwt_token(1, username, "admin")
        
        # Store session (insecure - should use secure cookies)
        session["user_id"] = 1
        session["username"] = username
        session["token"] = token  # Token in session - vulnerable
        
        return jsonify({
            "token": token,
            "user_id": 1,
            "username": username
        })
    
    # Timing attack - different response time for existing vs non-existing users
    time.sleep(0.1)  # Simulates processing delay
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/oauth/authorize", methods=["GET"])
def oauth_authorize():
    """OAuth authorization - vulnerable implementation."""
    client_id = request.args.get("client_id")
    redirect_uri = request.args.get("redirect_uri")
    state = request.args.get("state")
    
    # Missing: Client ID validation
    # Missing: Redirect URI validation (open redirect vulnerability)
    # Missing: State parameter validation
    
    # Generate authorization code
    auth_code = hashlib.md5(f"{client_id}{time.time()}".encode()).hexdigest()
    
    # Store code (should expire quickly)
    token_store[auth_code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "expires": time.time() + 600  # 10 minutes
    }
    
    # Open redirect vulnerability
    return jsonify({
        "code": auth_code,
        "redirect_uri": redirect_uri  # Not validated
    })

@app.route("/oauth/token", methods=["POST"])
def oauth_token():
    """OAuth token exchange - vulnerable."""
    auth_code = request.json.get("code")
    client_id = request.json.get("client_id")
    client_secret = request.json.get("client_secret")
    
    # Missing: Client secret validation
    # Missing: Code expiration check
    # Missing: Code reuse prevention
    
    if auth_code in token_store:
        # Generate access token
        access_token = generate_jwt_token(1, "user", "user")
        refresh_token = hashlib.md5(f"{access_token}{time.time()}".encode()).hexdigest()
        
        return jsonify({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": 3600
        })
    
    return jsonify({"error": "Invalid code"}), 400

@app.route("/profile", methods=["GET"])
@require_auth
def get_profile():
    """Profile endpoint - information disclosure."""
    user_id = request.user.get("user_id")
    requested_id = request.args.get("user_id", user_id)
    
    # Missing: Authorization check - users can view other profiles
    # Missing: Data filtering - exposes sensitive data
    
    profile = {
        "user_id": requested_id,
        "username": "user",
        "email": "user@example.com",  # Should be hidden
        "phone": "123-456-7890",  # Should be hidden
        "address": "123 Main St",  # Should be hidden
        "ssn": "123-45-6789"  # Should NEVER be exposed
    }
    
    return jsonify(profile)

@app.route("/admin/users", methods=["GET"])
@require_auth
def list_users():
    """Admin endpoint - missing proper authorization."""
    user_role = request.user.get("role")
    
    # Weak authorization check
    if user_role != "admin":
        return jsonify({"error": "Forbidden"}), 403
    
    # Missing: Pagination
    # Missing: Rate limiting
    # Exposes all user data
    
    users = [
        {"id": i, "username": f"user{i}", "email": f"user{i}@example.com"}
        for i in range(1000)
    ]
    
    return jsonify({"users": users})

@app.route("/refresh", methods=["POST"])
def refresh_token():
    """Token refresh - vulnerable implementation."""
    refresh_token = request.json.get("refresh_token")
    
    # Missing: Refresh token validation
    # Missing: Refresh token rotation
    # Missing: Refresh token expiration check
    
    # Generate new access token
    new_token = generate_jwt_token(1, "user", "user")
    
    return jsonify({
        "access_token": new_token,
        "token_type": "Bearer",
        "expires_in": 3600
    })

if __name__ == "__main__":
    app.run(debug=False)

