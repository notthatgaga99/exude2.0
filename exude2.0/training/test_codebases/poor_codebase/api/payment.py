"""Payment processing API - Poor security practices.

Vulnerabilities:
- Command injection
- Code injection
- Insecure deserialization
- Missing authentication
"""

import subprocess
import pickle
import os
from flask import Flask, request, jsonify

app = Flask(__name__)

# Hardcoded API keys
STRIPE_API_KEY = "hardcoded-payment-key-example"
PAYPAL_SECRET = "paypal_secret_key_here"

@app.route("/process_payment", methods=["POST"])
def process_payment():
    """Payment processing with command injection vulnerability."""
    amount = request.form.get("amount")
    payment_method = request.form.get("method")
    
    # Command injection vulnerability
    command = f"process_payment.sh {amount} {payment_method}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    
    return jsonify({"status": "processed", "output": result.stdout})

@app.route("/refund", methods=["POST"])
def refund():
    """Refund endpoint with code injection."""
    transaction_id = request.form.get("transaction_id")
    refund_data = request.form.get("data")
    
    # Code injection vulnerability - eval on user input
    try:
        refund_info = eval(refund_data)  # Dangerous!
        return jsonify({"status": "refunded", "info": refund_info})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/webhook", methods=["POST"])
def webhook():
    """Webhook endpoint with insecure deserialization."""
    data = request.data
    
    # Insecure deserialization
    try:
        payload = pickle.loads(data)  # Dangerous!
        return jsonify({"status": "processed", "payload": payload})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/export_transactions", methods=["GET"])
def export_transactions():
    """Export transactions with command injection."""
    date_range = request.args.get("date_range", "")
    format_type = request.args.get("format", "csv")
    
    # Command injection vulnerability
    command = f"export_transactions.py --date '{date_range}' --format {format_type}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    
    return jsonify({"export": result.stdout})

@app.route("/generate_report", methods=["POST"])
def generate_report():
    """Report generation with OS command injection."""
    report_type = request.form.get("type")
    filters = request.form.get("filters", "")
    
    # OS command injection
    script_path = f"/scripts/generate_{report_type}_report.sh"
    command = f"bash {script_path} {filters}"
    os.system(command)  # Dangerous!
    
    return jsonify({"status": "report_generated"})

@app.route("/validate_card", methods=["POST"])
def validate_card():
    """Card validation with eval vulnerability."""
    card_data = request.form.get("card_data")
    
    # Code injection via eval
    validation_rule = request.form.get("rule", "len(card_data) == 16")
    
    try:
        result = eval(validation_rule)  # Dangerous!
        return jsonify({"valid": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == "__main__":
    app.run(debug=True)

