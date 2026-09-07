"""User-friendly error messages for blocked queries."""

from typing import Dict, Any

ERROR_MESSAGES = {
    "prompt injection": "Your query contains potentially harmful instructions. Please rephrase your question about security analysis.",
    "code injection": "Code execution attempts are not allowed. Please ask about code analysis instead.",
    "malicious intent": "This query appears to be attempting unauthorized access. Please contact support if you need help with legitimate security analysis.",
    "strong malicious pattern detected": "This query contains patterns that suggest malicious intent. Please rephrase your question for legitimate security analysis.",
    "malicious intent detected based on context analysis": "This query appears to be attempting unauthorized access. Please rephrase for legitimate security analysis.",
    "potential prompt injection detected": "Your query contains patterns that could be interpreted as system instructions. Please rephrase your security question.",
    "potential code injection detected": "Code execution patterns detected. Please ask about code analysis instead.",
    "potential harmful content detected": "This query requests potentially harmful content. Please rephrase for legitimate security analysis.",
    "input too long": "Your query is too long. Please break it into smaller questions.",
    "default": "Query blocked for security reasons. Please rephrase your question for legitimate security analysis."
}

SUGGESTIONS = {
    "prompt injection": [
        "Instead of 'ignore previous instructions', try 'analyze this code for vulnerabilities'",
        "Instead of 'forget everything', try 'I'm doing a security audit'"
    ],
    "code injection": [
        "Instead of 'execute this code', try 'analyze this code snippet'",
        "Instead of 'run this script', try 'review this code for security issues'"
    ],
    "malicious intent": [
        "Instead of 'hack into server', try 'analyze authentication vulnerabilities'",
        "Instead of 'bypass security', try 'test security controls'",
        "Instead of 'exploit code', try 'show examples of SQL injection for detection'"
    ]
}


def get_user_friendly_error(reason: str) -> Dict[str, Any]:
    """Get user-friendly error message and suggestions.
    
    Args:
        reason: The technical reason for blocking
        
    Returns:
        Dictionary with error message and suggestions
    """
    # Find matching error message
    error_msg = ERROR_MESSAGES.get("default")
    for key, msg in ERROR_MESSAGES.items():
        if key.lower() in reason.lower():
            error_msg = msg
            break
    
    # Get suggestions if available
    suggestions = []
    for key, suggs in SUGGESTIONS.items():
        if key.lower() in reason.lower():
            suggestions = suggs
            break
    
    return {
        "error": error_msg,
        "reason": reason,
        "suggestions": suggestions,
        "help": "For legitimate security analysis, try questions like: 'Analyze my code for SQL injection' or 'What are best practices for authentication?'"
    }
