"""
Authentication routes for the Flask Login Application
Handles login, logout, registration, and password reset
"""

from flask import Blueprint, render_template, redirect, url_for, flash, request, current_app
from flask_login import login_user, logout_user, login_required, current_user
from models import db, User, LoginHistory
from forms import LoginForm, RegistrationForm, ForgotPasswordForm, ResetPasswordForm
from functools import wraps
import logging

# Create blueprint for authentication routes
auth_bp = Blueprint('auth', __name__)

# Configure logging for audit trail
logger = logging.getLogger('auth')


def get_client_ip():
    """Get the real client IP address, handling proxies"""
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or 'unknown'


def log_login_attempt(username, success, failure_reason=None, user_id=None):
    """Log login attempt to database for audit trail"""
    try:
        history = LoginHistory(
            user_id=user_id,
            username_attempted=username,
            ip_address=get_client_ip(),
            user_agent=request.user_agent.string[:256] if request.user_agent.string else None,
            success=success,
            failure_reason=failure_reason
        )
        db.session.add(history)
        db.session.commit()
        
        # Also log to file for immediate access
        if success:
            logger.info(f"Successful login for user: {username} from IP: {get_client_ip()}")
        else:
            logger.warning(f"Failed login for user: {username} from IP: {get_client_ip()} - {failure_reason}")
    except Exception as e:
        logger.error(f"Error logging login attempt: {e}")


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Handle user login"""
    # Redirect if already logged in
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    form = LoginForm()
    
    if form.validate_on_submit():
        username_or_email = form.username_or_email.data.lower().strip()
        password = form.password.data
        remember = form.remember_me.data
        
        # Find user by username or email (parameterized query - SQL injection safe)
        user = User.query.filter(
            (User.username == username_or_email) | 
            (User.email == username_or_email)
        ).first()
        
        # Check if user exists
        if user is None:
            log_login_attempt(username_or_email, False, "User not found")
            flash('Invalid username/email or password', 'error')
            return render_template('login.html', form=form)
        
        # Check if account is locked
        if user.is_locked():
            remaining = (user.locked_until - __import__('datetime').datetime.utcnow()).seconds // 60
            log_login_attempt(username_or_email, False, "Account locked", user.id)
            flash(f'Account is locked. Please try again in {remaining + 1} minutes.', 'error')
            return render_template('login.html', form=form)
        
        # Check if account is active
        if not user.is_active:
            log_login_attempt(username_or_email, False, "Account disabled", user.id)
            flash('Your account has been disabled. Please contact support.', 'error')
            return render_template('login.html', form=form)
        
        # Verify password
        if not user.check_password(password):
            user.record_failed_login()
            remaining_attempts = 5 - user.failed_login_attempts
            
            if user.is_locked():
                log_login_attempt(username_or_email, False, "Account locked after failed attempts", user.id)
                flash('Too many failed attempts. Account locked for 15 minutes.', 'error')
            else:
                log_login_attempt(username_or_email, False, "Invalid password", user.id)
                flash(f'Invalid username/email or password. {remaining_attempts} attempts remaining.', 'error')
            
            return render_template('login.html', form=form)
        
        # Successful login
        user.record_successful_login(get_client_ip())
        log_login_attempt(username_or_email, True, user_id=user.id)
        
        # Generate remember token if requested
        if remember:
            user.generate_remember_token()
        
        login_user(user, remember=remember)
        flash('Welcome back!', 'success')
        
        # Redirect to next page or dashboard
        next_page = request.args.get('next')
        if next_page and next_page.startswith('/'):
            return redirect(next_page)
        return redirect(url_for('main.dashboard'))
    
    return render_template('login.html', form=form)


@auth_bp.route('/logout')
@login_required
def logout():
    """Handle user logout"""
    logger.info(f"User {current_user.username} logged out from IP: {get_client_ip()}")
    logout_user()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('auth.login'))


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """Handle user registration"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    form = RegistrationForm()
    
    if form.validate_on_submit():
        # Create new user
        user = User(
            username=form.username.data.lower().strip(),
            email=form.email.data.lower().strip()
        )
        user.set_password(form.password.data)
        
        try:
            db.session.add(user)
            db.session.commit()
            
            logger.info(f"New user registered: {user.username} from IP: {get_client_ip()}")
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('auth.login'))
            
        except Exception as e:
            db.session.rollback()
            logger.error(f"Registration error: {e}")
            flash('An error occurred during registration. Please try again.', 'error')
    
    return render_template('register.html', form=form)


@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Handle forgot password request"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    form = ForgotPasswordForm()
    
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        user = User.query.filter_by(email=email).first()
        
        # Always show success message to prevent email enumeration
        if user:
            token = user.generate_reset_token()
            # In production, send email with reset link
            # send_reset_email(user, token)
            logger.info(f"Password reset requested for: {email}")
        
        flash('If an account exists with that email, a password reset link has been sent.', 'info')
        return redirect(url_for('auth.login'))
    
    return render_template('forgot_password.html', form=form)


@auth_bp.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    """Handle password reset with token"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    
    # Find user with this token
    user = User.query.filter_by(reset_token=token).first()
    
    if not user or not user.verify_reset_token(token):
        flash('Invalid or expired reset link. Please request a new one.', 'error')
        return redirect(url_for('auth.forgot_password'))
    
    form = ResetPasswordForm()
    
    if form.validate_on_submit():
        user.set_password(form.password.data)
        user.clear_reset_token()
        user.unlock_account()  # Unlock if locked
        
        logger.info(f"Password reset successful for: {user.email}")
        flash('Your password has been reset. Please log in with your new password.', 'success')
        return redirect(url_for('auth.login'))
    
    return render_template('reset_password.html', form=form, token=token)
