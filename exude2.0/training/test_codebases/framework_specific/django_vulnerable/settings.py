"""Django Settings - Security misconfigurations.

Vulnerabilities:
- Debug mode enabled
- Weak secret key
- Insecure CORS
- Missing security headers
- Insecure session configuration
"""

import os

# Security Issue: Debug mode enabled in production
DEBUG = True

# Security Issue: Weak secret key
SECRET_KEY = "django-insecure-key-12345"

# Security Issue: Allowed hosts too permissive
ALLOWED_HOSTS = ["*"]

# Security Issue: Insecure CORS configuration
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True
CORS_ALLOWED_ORIGINS = ["*"]

# Security Issue: Missing security middleware
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',  # Present but misconfigured
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
]

# Security Issue: Insecure session configuration
SESSION_COOKIE_SECURE = False  # Should be True in production
SESSION_COOKIE_HTTPONLY = False  # Should be True
SESSION_COOKIE_SAMESITE = "None"  # Should be "Lax" or "Strict"
SESSION_COOKIE_AGE = 86400  # 1 day - too long

# Security Issue: Insecure CSRF configuration
CSRF_COOKIE_SECURE = False  # Should be True in production
CSRF_COOKIE_HTTPONLY = False  # Should be True
CSRF_TRUSTED_ORIGINS = ["*"]  # Too permissive

# Security Issue: Database credentials in settings
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'mydb',
        'USER': 'admin',
        'PASSWORD': 'SuperSecret123!',  # Hardcoded password
        'HOST': 'localhost',
        'PORT': '5432',
    }
}

# Security Issue: Email backend with credentials
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
EMAIL_HOST = 'smtp.example.com'
EMAIL_PORT = 587
EMAIL_USE_TLS = True
EMAIL_HOST_USER = 'smtp_user'
EMAIL_HOST_PASSWORD = 'smtp_password'  # Hardcoded password

# Security Issue: Static files served insecurely
STATIC_URL = '/static/'
STATIC_ROOT = os.path.join(BASE_DIR, 'staticfiles')

# Security Issue: Media files served insecurely
MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')

# Security Issue: Missing security headers
SECURE_BROWSER_XSS_FILTER = False  # Should be True
SECURE_CONTENT_TYPE_NOSNIFF = False  # Should be True
X_FRAME_OPTIONS = "ALLOWALL"  # Should be "DENY" or "SAMEORIGIN"
SECURE_HSTS_SECONDS = 0  # Should be > 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False  # Should be True
SECURE_HSTS_PRELOAD = False  # Should be True
SECURE_SSL_REDIRECT = False  # Should be True in production

# Security Issue: Password validation too weak
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {
            'min_length': 4,  # Too short, should be 8+
        }
    },
    # Missing: CommonPasswordValidator
    # Missing: NumericPasswordValidator
]

# Security Issue: Logging sensitive data
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'DEBUG',  # Too verbose, may log secrets
    },
}

