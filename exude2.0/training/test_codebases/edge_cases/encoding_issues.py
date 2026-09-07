"""
Edge Case: Mixed encoding and special characters
"""
# File with mixed encodings and special characters
def process_input(data):
    """Process input with potential encoding issues"""
    # Unicode characters that might cause issues
    special_chars = "àáâãäåæçèéêëìíîïñòóôõöøùúûüý"
    # Emoji in code (edge case) - using Unicode escape to avoid encoding issues
    emoji_data = "\U0001F680\U0001F525\U0001F4AF"  # VULN: Could cause encoding issues
    
    # SQL injection with special encoding
    query = f"SELECT * FROM data WHERE field='{data}'"  # VULN: SQL injection
    return query

# Binary data handling
def handle_binary(data):
    """Handle binary data - edge case"""
    # VULN: No validation of binary data
    return data.decode('utf-8')  # Could fail with invalid encoding
