"""
Dependency Conflicts - Complex scenarios requiring wrappers
"""
# Conflicting dependencies
# Package A requires: requests==2.25.0
# Package B requires: requests==2.28.0
# Both are used in critical paths

import requests  # Version conflict - can't upgrade without breaking one package

def api_call_v1(url, data):
    """Uses requests 2.25.0 API"""
    # Old API style
    response = requests.post(url, data=data, verify=False)  # VULN: SSL verification disabled
    return response.text

def api_call_v2(url, json_data):
    """Requires requests 2.28.0 API"""
    # New API style
    response = requests.post(url, json=json_data, timeout=None)  # VULN: No timeout
    return response.json()

# Both functions are used in production
# Can't upgrade requests without breaking one
# Need wrapper/adapter pattern
