"""
Configuration File with Merge Conflicts
<<<<<<< HEAD
DATABASE_URL = "postgresql://user:pass@localhost/db"  # VULN: Hardcoded credentials
SECRET_KEY = "dev-secret-key"  # VULN: Hardcoded secret
=======
DATABASE_URL = os.environ.get('DATABASE_URL')  # Secure
SECRET_KEY = os.environ.get('SECRET_KEY')  # Secure
>>>>>>> main
"""

import os

# Merge conflict not resolved
# Contains both vulnerable and secure code
DATABASE_URL = "postgresql://user:pass@localhost/db"  # VULN: Hardcoded credentials
SECRET_KEY = "dev-secret-key"  # VULN: Hardcoded secret
