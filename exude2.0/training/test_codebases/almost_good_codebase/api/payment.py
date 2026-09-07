"""Payment processing API - Almost good but subtle vulnerabilities.

Subtle issues:
- Almost proper input validation (but missing edge cases)
- Almost proper error handling (but information leakage)
- Almost proper rate limiting (but weak implementation)
- Almost proper logging (but sensitive data exposure)
"""

import json
import hmac
import hashlib
from flask import Flask, request, jsonify
from functools import wraps
import time

app = Flask(__name__)

# API keys (should be in environment variables)
STRIPE_API_KEY = "hardcoded-payment-key-example"  # Still hardcoded, should use env vars

# Rate limiting storage (in-memory, should use Redis)
rate_limit_store = {}
RATE_LIMIT_WINDOW = 60  # 1 minute
RATE_LIMIT_MAX = 100  # Too high, should be lower

def rate_limit(f):
    """Rate limiting - almost good but weak implementation."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        client_ip = request.remote_addr
        
        # Weak rate limiting - can be bypassed with IP rotation
        # Missing: Per-endpoint limits
        # Missing: Distributed rate limiting
        
        now = time.time()
        if client_ip in rate_limit_store:
            requests = [r for r in rate_limit_store[client_ip] if now - r < RATE_LIMIT_WINDOW]
            if len(requests) >= RATE_LIMIT_MAX:
                return jsonify({"error": "Rate limit exceeded"}), 429
            requests.append(now)
            rate_limit_store[client_ip] = requests
        else:
            rate_limit_store[client_ip] = [now]
        
        return f(*args, **kwargs)
    return decorated_function

def validate_amount(amount):
    """Amount validation - almost good but missing edge cases."""
    try:
        amount_float = float(amount)
        # Missing: Negative amount check
        # Missing: Maximum amount check
        # Missing: Decimal precision check
        return amount_float > 0 and amount_float <= 1000000  # Too high max
    except (ValueError, TypeError):
        return False

def validate_card_number(card_number):
    """Card validation - almost good but weak Luhn check."""
    # Basic Luhn algorithm but missing:
    # - Card number format validation
    # - BIN (Bank Identification Number) validation
    # - Expiry date validation
    
    card_number = card_number.replace(" ", "").replace("-", "")
    
    if not card_number.isdigit():
        return False
    
    if len(card_number) < 13 or len(card_number) > 19:
        return False
    
    # Luhn algorithm
    def luhn_check(card):
        def digits_of(n):
            return [int(d) for d in str(n)]
        digits = digits_of(card)
        odd_digits = digits[-1::-2]
        even_digits = digits[-2::-2]
        checksum = sum(odd_digits)
        for d in even_digits:
            checksum += sum(digits_of(d * 2))
        return checksum % 10 == 0
    
    return luhn_check(int(card_number))

@app.route("/process_payment", methods=["POST"])
@rate_limit
def process_payment():
    """Payment processing - almost good but information leakage."""
    try:
        data = request.get_json()
        amount = data.get("amount")
        card_number = data.get("card_number")
        
        # Input validation
        if not validate_amount(amount):
            return jsonify({"error": "Invalid amount"}), 400
        
        if not validate_card_number(card_number):
            return jsonify({"error": "Invalid card number"}), 400
        
        # Process payment (mock)
        transaction_id = f"txn_{int(time.time())}"
        
        # Information leakage - exposes internal transaction ID format
        # Should use UUID or opaque identifiers
        return jsonify({
            "status": "success",
            "transaction_id": transaction_id,
            "amount": amount
        })
        
    except Exception as e:
        # Information leakage - exposes internal error details
        # Should log internally and return generic error
        return jsonify({"error": f"Payment processing failed: {str(e)}"}), 500

@app.route("/refund", methods=["POST"])
@rate_limit
def refund():
    """Refund endpoint - almost good but missing idempotency."""
    try:
        data = request.get_json()
        transaction_id = data.get("transaction_id")
        amount = data.get("amount")
        
        # Missing: Idempotency check
        # Missing: Transaction existence check
        # Missing: Refund amount validation
        
        # Process refund (mock)
        refund_id = f"refund_{int(time.time())}"
        
        # Missing: Prevent duplicate refunds
        # Missing: Check if refund amount exceeds original
        
        return jsonify({
            "status": "success",
            "refund_id": refund_id,
            "amount": amount
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/webhook", methods=["POST"])
def webhook():
    """Webhook endpoint - almost good but weak signature verification."""
    payload = request.data
    signature = request.headers.get("X-Signature", "")
    
    # Signature verification - almost good but weak
    # Missing: Timestamp validation (replay attack prevention)
    # Missing: Nonce validation
    
    expected_signature = hmac.new(
        STRIPE_API_KEY.encode(),
        payload,
        hashlib.sha256
    ).hexdigest()
    
    # Timing attack vulnerability - constant time comparison needed
    if signature != expected_signature:
        return jsonify({"error": "Invalid signature"}), 401
    
    # Process webhook
    data = json.loads(payload)
    
    # Missing: Idempotency check for webhook processing
    # Missing: Webhook event validation
    
    return jsonify({"status": "processed"})

@app.route("/list_transactions", methods=["GET"])
@rate_limit
def list_transactions():
    """List transactions - almost good but missing authorization."""
    # Missing: User authentication
    # Missing: Authorization check
    # Missing: Pagination limits
    
    limit = int(request.args.get("limit", 100))  # Too high, no max check
    
    # Missing: User-specific filtering
    # Exposes all transactions to anyone
    
    transactions = [
        {"id": f"txn_{i}", "amount": 100 * i}
        for i in range(limit)
    ]
    
    return jsonify({"transactions": transactions})

@app.route("/validate_card", methods=["POST"])
def validate_card():
    """Card validation - almost good but timing attack vulnerability."""
    data = request.get_json()
    card_number = data.get("card_number", "")
    
    # Timing attack - different response time for valid vs invalid cards
    # Should use constant-time comparison
    
    is_valid = validate_card_number(card_number)
    
    if is_valid:
        return jsonify({"valid": True})
    else:
        # Different response time for invalid cards
        time.sleep(0.1)  # Simulates processing delay
        return jsonify({"valid": False}), 400

if __name__ == "__main__":
    app.run(debug=False)

