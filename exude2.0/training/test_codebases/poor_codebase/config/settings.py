"""Configuration settings - Poor security practices.

Vulnerabilities:
- Hardcoded secrets
- Weak encryption keys
- Exposed credentials
- Insecure configuration
"""

# Hardcoded secrets
DATABASE_PASSWORD = "SuperSecret123!"
API_KEY = "hardcoded-payment-key-example"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Weak encryption key
ENCRYPTION_KEY = "12345"  # Too short, weak

# Exposed credentials
DB_USERNAME = "admin"
DB_PASSWORD = "password"
DB_HOST = "localhost"
DB_PORT = 5432

# Insecure settings
DEBUG = True  # Should be False in production
ALLOWED_HOSTS = ["*"]  # Too permissive
CORS_ORIGINS = ["*"]  # Too permissive

# Session settings
SESSION_COOKIE_SECURE = False  # Should be True in production
SESSION_COOKIE_HTTPONLY = False  # Should be True
SESSION_COOKIE_SAMESITE = "None"  # Insecure

# JWT settings
JWT_SECRET = "my_secret_key"  # Weak secret
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION = 3600  # 1 hour - too long

# API keys in code
STRIPE_SECRET_KEY = "hardcoded-payment-key-example"
PAYPAL_CLIENT_ID = "paypal_client_id_here"
PAYPAL_CLIENT_SECRET = "paypal_secret_here"

# Database connection string with credentials
DATABASE_URL = f"postgresql://{DB_USERNAME}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/mydb"

# Redis connection with password
REDIS_PASSWORD = "redis_password_123"
REDIS_URL = f"redis://:{REDIS_PASSWORD}@localhost:6379/0"

# SMTP credentials
SMTP_USERNAME = "smtp_user"
SMTP_PASSWORD = "smtp_password"
SMTP_HOST = "smtp.example.com"
SMTP_PORT = 587

# Third-party API keys
GOOGLE_API_KEY = "AIzaSyDummyKey123456789"
TWITTER_API_KEY = "twitter_key_here"
TWITTER_API_SECRET = "twitter_secret_here"

# Encryption settings
ENCRYPTION_ALGORITHM = "DES"  # Weak, deprecated
ENCRYPTION_MODE = "ECB"  # Insecure mode

# Security settings
PASSWORD_MIN_LENGTH = 4  # Too short
PASSWORD_REQUIRE_UPPERCASE = False
PASSWORD_REQUIRE_NUMBERS = False
PASSWORD_REQUIRE_SPECIAL = False

# Rate limiting
RATE_LIMIT_ENABLED = False  # Should be True
RATE_LIMIT_REQUESTS = 1000  # Too high
RATE_LIMIT_WINDOW = 60  # 1 minute - too long

# Logging
LOG_LEVEL = "DEBUG"  # Too verbose, may expose secrets
LOG_SENSITIVE_DATA = True  # Should be False

