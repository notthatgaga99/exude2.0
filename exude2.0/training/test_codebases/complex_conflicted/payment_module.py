"""
Payment Processing Module
Contains payment-related vulnerabilities
"""

import requests
import json

STRIPE_API_KEY = "hardcoded-payment-key-example"  # VULN: Hardcoded API key

def process_payment(amount, card_number):
    """VULN: Insecure payment processing"""
    # No validation
    # No encryption
    # Hardcoded API key
    headers = {
        "Authorization": f"Bearer {STRIPE_API_KEY}",  # VULN: Hardcoded key
        "Content-Type": "application/json"
    }
    data = {
        "amount": amount,
        "card": card_number  # VULN: No encryption
    }
    response = requests.post("https://api.stripe.com/v1/charges", headers=headers, json=data)
    return response.json()

def refund_payment(payment_id):
    """VULN: SSRF, No authorization"""
    url = request.args.get('refund_url')  # VULN: SSRF
    response = requests.get(url)  # VULN: SSRF
    return response.text
