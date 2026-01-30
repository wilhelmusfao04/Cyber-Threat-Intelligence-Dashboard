"""
Configuration file for Flask Login Application
Contains all secret keys and configuration settings
IMPORTANT: In production, use environment variables for sensitive data
"""

import os
from datetime import timedelta

class Config:
    """Base configuration class"""
    
    # Secret key for session management and CSRF protection
    # In production, use: os.environ.get('SECRET_KEY')
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-super-secret-key-change-in-production-12345'
    
    # Database configuration
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or 'sqlite:///app.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Session configuration
    SESSION_TYPE = 'filesystem'
    SESSION_PERMANENT = False
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # Session timeout
    SESSION_COOKIE_SECURE = True  # Only send cookie over HTTPS
    SESSION_COOKIE_HTTPONLY = True  # Prevent JavaScript access to session cookie
    SESSION_COOKIE_SAMESITE = 'Lax'  # CSRF protection
    
    # Remember me cookie settings
    REMEMBER_COOKIE_DURATION = timedelta(days=14)
    REMEMBER_COOKIE_SECURE = True
    REMEMBER_COOKIE_HTTPONLY = True
    
    # Security settings
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION = timedelta(minutes=15)
    PASSWORD_MIN_LENGTH = 8
    
    # Rate limiting
    RATELIMIT_DEFAULT = "100 per hour"
    RATELIMIT_STORAGE_URL = "memory://"
    
    # Mail configuration (for password reset)
    MAIL_SERVER = os.environ.get('MAIL_SERVER') or 'smtp.gmail.com'
    MAIL_PORT = int(os.environ.get('MAIL_PORT') or 587)
    MAIL_USE_TLS = True
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD')
    MAIL_DEFAULT_SENDER = os.environ.get('MAIL_DEFAULT_SENDER') or 'noreply@example.com'
    
    # ==================== Threat Intelligence API Keys ====================
    # Get your free API keys from:
    # - AbuseIPDB: https://www.abuseipdb.com/account/api
    # - VirusTotal: https://www.virustotal.com/gui/my-apikey
    # - AlienVault OTX: https://otx.alienvault.com/api
    # - Shodan: https://account.shodan.io/
    # - GreyNoise: https://viz.greynoise.io/account/api-key
    # - IBM X-Force: https://exchange.xforce.ibmcloud.com/settings/api
    # - NVD: https://nvd.nist.gov/developers/request-an-api-key (optional)
    
    ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY')
    VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY')
    ALIENVAULT_OTX_API_KEY = os.environ.get('ALIENVAULT_OTX_API_KEY')
    SHODAN_API_KEY = os.environ.get('SHODAN_API_KEY')
    GREYNOISE_API_KEY = os.environ.get('GREYNOISE_API_KEY')
    XFORCE_API_KEY = os.environ.get('XFORCE_API_KEY')
    XFORCE_API_PASSWORD = os.environ.get('XFORCE_API_PASSWORD')
    MISP_URL = os.environ.get('MISP_URL')  # e.g., https://your-misp-instance.com
    MISP_API_KEY = os.environ.get('MISP_API_KEY')
    NVD_API_KEY = os.environ.get('NVD_API_KEY')  # Optional but recommended


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    SESSION_COOKIE_SECURE = False  # Allow HTTP in development
    REMEMBER_COOKIE_SECURE = False


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    # In production, ensure SECRET_KEY is set via environment variable
    SECRET_KEY = os.environ.get('SECRET_KEY')
    
    # Force HTTPS
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False


# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
