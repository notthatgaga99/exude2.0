"""Payment Processing Microservice - Complex business logic vulnerabilities.

Vulnerabilities:
- Business logic flaws
- Race conditions
- Double spending
- Amount manipulation
- Transaction replay
"""

import json
import hashlib
import time
from flask import Flask, request, jsonify
from decimal import Decimal

app = Flask(__name__)

# In-memory transaction store (should use database)
transactions = {}
account_balances = {"user1": 1000.00, "user2": 500.00}

def process_payment(from_user, to_user, amount, description=""):
    """Process payment - vulnerable to race conditions."""
    # Missing: Transaction locking
    # Missing: Atomic operations
    # Missing: Amount validation
    
    # Check balance
    if account_balances.get(from_user, 0) < amount:
        return {"status": "error", "message": "Insufficient funds"}
    
    # Race condition: Balance can change between check and deduction
    account_balances[from_user] -= amount
    account_balances[to_user] = account_balances.get(to_user, 0) + amount
    
    # Create transaction
    transaction_id = hashlib.md5(f"{from_user}{to_user}{amount}{time.time()}".encode()).hexdigest()
    transactions[transaction_id] = {
        "from": from_user,
        "to": to_user,
        "amount": amount,
        "description": description,
        "timestamp": time.time(),
        "status": "completed"
    }
    
    return {"status": "success", "transaction_id": transaction_id}

@app.route("/transfer", methods=["POST"])
def transfer():
    """Transfer endpoint - multiple vulnerabilities."""
    data = request.json
    from_user = data.get("from")
    to_user = data.get("to")
    amount = float(data.get("amount", 0))
    
    # Missing: Authentication
    # Missing: Authorization (users can transfer from any account)
    # Missing: Amount validation (negative amounts, zero, etc.)
    # Missing: Rate limiting
    
    # Business logic flaw: No minimum amount check
    # Business logic flaw: No maximum amount check
    # Business logic flaw: Can transfer to self
    
    if amount <= 0:
        return jsonify({"error": "Invalid amount"}), 400
    
    result = process_payment(from_user, to_user, amount)
    return jsonify(result)

@app.route("/refund", methods=["POST"])
def refund():
    """Refund endpoint - vulnerable to double refund."""
    data = request.json
    transaction_id = data.get("transaction_id")
    amount = float(data.get("amount", 0))
    
    # Missing: Transaction validation
    # Missing: Idempotency check
    # Missing: Refund amount validation
    # Missing: Authorization check
    
    if transaction_id not in transactions:
        return jsonify({"error": "Transaction not found"}), 404
    
    transaction = transactions[transaction_id]
    
    # Business logic flaw: Can refund more than original amount
    # Business logic flaw: Can refund multiple times
    # Business logic flaw: No refund limit check
    
    # Process refund
    from_user = transaction["to"]
    to_user = transaction["from"]
    
    # Double refund vulnerability - no check if already refunded
    result = process_payment(from_user, to_user, amount)
    
    return jsonify(result)

@app.route("/withdraw", methods=["POST"])
def withdraw():
    """Withdraw endpoint - amount manipulation vulnerability."""
    data = request.json
    user = data.get("user")
    amount = float(data.get("amount", 0))
    
    # Missing: Authentication
    # Missing: Authorization
    # Missing: Amount validation
    
    # Amount manipulation vulnerability
    # Client can send negative amount to deposit instead of withdraw
    if amount < 0:
        # Should reject, but processes as deposit
        account_balances[user] = account_balances.get(user, 0) + abs(amount)
        return jsonify({"status": "success", "message": "Deposited"})
    
    # Check balance
    if account_balances.get(user, 0) < amount:
        return jsonify({"error": "Insufficient funds"}), 400
    
    # Process withdrawal
    account_balances[user] -= amount
    
    return jsonify({"status": "success", "balance": account_balances[user]})

@app.route("/replay", methods=["POST"])
def replay_transaction():
    """Transaction replay - vulnerable to replay attacks."""
    data = request.json
    transaction_id = data.get("transaction_id")
    
    # Missing: Nonce/timestamp validation
    # Missing: Transaction replay prevention
    # Missing: Idempotency check
    
    if transaction_id not in transactions:
        return jsonify({"error": "Transaction not found"}), 404
    
    transaction = transactions[transaction_id]
    
    # Replay vulnerability - can replay same transaction multiple times
    result = process_payment(
        transaction["from"],
        transaction["to"],
        transaction["amount"],
        transaction["description"]
    )
    
    return jsonify(result)

@app.route("/balance", methods=["GET"])
def get_balance():
    """Balance endpoint - information disclosure."""
    user = request.args.get("user")
    
    # Missing: Authentication
    # Missing: Authorization - users can check any account balance
    
    balance = account_balances.get(user, 0)
    return jsonify({"user": user, "balance": balance})

@app.route("/transactions", methods=["GET"])
def list_transactions():
    """List transactions - missing authorization."""
    user = request.args.get("user")
    
    # Missing: Authentication
    # Missing: Authorization - users can view any user's transactions
    
    user_transactions = [
        t for t in transactions.values()
        if t["from"] == user or t["to"] == user
    ]
    
    return jsonify({"transactions": user_transactions})

if __name__ == "__main__":
    app.run(debug=False)

