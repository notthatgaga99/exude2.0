"""
Resistance Scenarios - Code that owner refuses to change
"""
# Owner says: "This works, don't touch it"
# But it has security issues

# Scenario 1: "We can't change the API, customers depend on it"
def legacy_api_endpoint(user_input):
    """Owner says: Can't change, breaking change for customers"""
    # Insecure but "working" code
    query = "SELECT * FROM data WHERE field='" + user_input + "'"  # VULN: SQL injection
    # Owner refuses to use parameterized queries
    # Solution: Wrapper that sanitizes input before legacy code
    
    return query

# Scenario 2: "The library is too old to update"
import old_library  # Version 1.0.0 from 2010, has known CVEs
# Owner says: "Updating breaks everything"
# Solution: Wrapper that adds security checks

def use_old_library(data):
    """Uses old library with vulnerabilities"""
    # Old library has no input validation
    result = old_library.process(data)  # VULN: No validation
    return result

# Scenario 3: "Performance is more important than security"
def fast_but_insecure(data):
    """Owner prioritizes speed over security"""
    # No validation for performance
    return eval(data)  # VULN: Code injection, but "fast"
    # Solution: Wrapper that validates then calls fast function

# Scenario 4: "We'll fix it later" - technical debt
TODO_SECURITY_FIX = True  # Flag that never gets addressed
def temporary_workaround(data):
    """Temporary solution that became permanent"""
    # Quick fix that stayed
    if TODO_SECURITY_FIX:
        return insecure_process(data)  # VULN: Never fixed
    return secure_process(data)

def insecure_process(data):
    """Insecure but "temporary" implementation"""
    return data.replace("'", "")  # VULN: Weak sanitization
