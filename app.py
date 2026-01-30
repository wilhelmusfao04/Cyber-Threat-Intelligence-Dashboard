"""
Main Flask Application Factory
Creates and configures the Flask application with all security features
"""

import os
import logging
from datetime import timedelta
from flask import Flask, redirect, url_for, request
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

from config import config
from models import db, User, init_db
from routes import auth_bp, main_bp
from routes.threat_api import threat_api


def create_app(config_name=None):
    """
    Application factory function
    Creates and configures the Flask application
    """
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV', 'development')
    
    app = Flask(__name__)
    app.config.from_object(config[config_name])
    
    # Configure logging
    configure_logging(app)
    
    # Initialize extensions
    init_extensions(app)
    
    # Register blueprints
    register_blueprints(app)
    
    # Register error handlers
    register_error_handlers(app)
    
    # Add security headers (except in development)
    if config_name != 'development':
        configure_security_headers(app)
    
    return app


def configure_logging(app):
    """Configure application logging"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('app.log'),
            logging.StreamHandler()
        ]
    )
    
    # Create auth logger for audit trail
    auth_logger = logging.getLogger('auth')
    auth_handler = logging.FileHandler('auth_audit.log')
    auth_handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s'
    ))
    auth_logger.addHandler(auth_handler)


def init_extensions(app):
    """Initialize Flask extensions"""
    
    # Initialize database
    init_db(app)
    
    # Initialize CSRF protection
    csrf = CSRFProtect()
    csrf.init_app(app)
    
    # Initialize Flask-Login
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message = 'Please log in to access this page.'
    login_manager.login_message_category = 'info'
    login_manager.session_protection = 'strong'
    
    @login_manager.user_loader
    def load_user(user_id):
        """Load user by ID for Flask-Login"""
        return User.query.get(int(user_id))
    
    # Initialize rate limiter
    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=["200 per day", "50 per hour"],
        storage_uri="memory://"
    )
    
    # Apply stricter rate limits to auth routes
    @app.before_request
    def check_rate_limit():
        """Apply rate limiting to authentication routes"""
        pass  # Rate limiting is handled by the limiter decorator
    
    # Store limiter on app for use in routes
    app.limiter = limiter


def register_blueprints(app):
    """Register Flask blueprints"""
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(main_bp)
    app.register_blueprint(threat_api)  # Threat Intelligence API
    
    # Root redirect
    @app.route('/')
    def index():
        return redirect(url_for('main.index'))


def configure_security_headers(app):
    """Configure security headers using Flask-Talisman"""
    csp = {
        'default-src': "'self'",
        'style-src': ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        'font-src': ["'self'", "https://fonts.gstatic.com"],
        'script-src': ["'self'", "'unsafe-inline'"],
        'img-src': ["'self'", "data:"],
    }
    
    Talisman(
        app,
        force_https=True,
        strict_transport_security=True,
        session_cookie_secure=True,
        content_security_policy=csp
    )


def register_error_handlers(app):
    """Register error handlers"""
    
    @app.errorhandler(400)
    def bad_request(error):
        from flask import render_template
        return render_template('errors/400.html'), 400
    
    @app.errorhandler(401)
    def unauthorized(error):
        from flask import render_template
        return render_template('errors/401.html'), 401
    
    @app.errorhandler(403)
    def forbidden(error):
        from flask import render_template
        return render_template('errors/403.html'), 403
    
    @app.errorhandler(404)
    def not_found(error):
        from flask import render_template
        return render_template('errors/404.html'), 404
    
    @app.errorhandler(429)
    def too_many_requests(error):
        from flask import render_template
        return render_template('errors/429.html'), 429
    
    @app.errorhandler(500)
    def internal_error(error):
        from flask import render_template
        db.session.rollback()
        return render_template('errors/500.html'), 500


# Create the application instance
app = create_app()

if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)
