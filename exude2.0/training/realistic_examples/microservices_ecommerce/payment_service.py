"""Payment Service - Realistic payment processing with vulnerabilities."""

from flask import Flask, request, jsonify
import requests
import json
import subprocess
import pickle
import yaml

app = Flask(__name__)

@app.route('/api/payment/process', methods=['POST'])
def process_payment():
    """Process payment - VULNERABLE: Command injection, SSRF, insecure deserialization."""
    data = request.get_json()
    amount = data.get('amount')
    card_number = data.get('card_number')
    webhook_url = data.get('webhook_url')
    
    # VULNERABILITY 1: Command Injection (Line 18)
    # User input in shell command
    result = subprocess.run(
        f"echo 'Processing payment for {card_number}' | logger",  # Command injection
        shell=True,  # Dangerous!
        capture_output=True
    )
    
    # VULNERABILITY 2: SSRF (Server-Side Request Forgery) (Line 24)
    # User-controlled URL without validation
    if webhook_url:
        response = requests.get(webhook_url)  # SSRF vulnerability
        # Could access internal services: http://localhost/admin, http://169.254.169.254/latest/meta-data
    
    # VULNERABILITY 3: Price Manipulation (Line 29)
    # Client-side amount not validated server-side
    # Attacker can send negative amount or modified amount
    if amount < 0:
        amount = 0  # Weak validation
    
    # Process payment (simplified)
    payment_id = f"PAY-{hash(card_number)}"
    
    return jsonify({
        'payment_id': payment_id,
        'amount': amount,  # Returns client-provided amount (vulnerable)
        'status': 'processed'
    }), 200

@app.route('/api/payment/webhook', methods=['POST'])
def webhook_handler():
    """Webhook handler - VULNERABLE: Insecure deserialization."""
    data = request.get_json()
    
    # VULNERABILITY 4: Insecure Deserialization (Line 48)
    # Pickle deserialization from user input
    if 'pickle_data' in data:
        payment_data = pickle.loads(data['pickle_data'])  # Dangerous!
        return jsonify({'status': 'processed'}), 200
    
    # VULNERABILITY 5: YAML Unsafe Load (Line 53)
    # YAML deserialization can execute code
    if 'yaml_config' in data:
        config = yaml.load(data['yaml_config'], Loader=yaml.Loader)  # Unsafe!
        return jsonify({'status': 'configured'}), 200
    
    return jsonify({'error': 'Invalid webhook data'}), 400

@app.route('/api/payment/refund', methods=['POST'])
def refund():
    """Refund payment - VULNERABLE: Business logic flaw."""
    data = request.get_json()
    payment_id = data.get('payment_id')
    amount = data.get('amount')
    
    # VULNERABILITY 6: Business Logic Flaw (Line 66)
    # No validation that refund amount <= original payment
    # Attacker can refund more than paid
    # No check if payment was already refunded
    # No rate limiting on refunds
    
    # Process refund (simplified)
    return jsonify({
        'refund_id': f"REF-{payment_id}",
        'amount': amount,  # No validation
        'status': 'refunded'
    }), 200

if __name__ == '__main__':
    app.run(debug=True)

