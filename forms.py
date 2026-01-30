"""
WTForms for the Flask Login Application
Includes form validation and CSRF protection
"""

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import (
    DataRequired, Email, Length, EqualTo, 
    ValidationError, Regexp
)
from models import User
import re


class LoginForm(FlaskForm):
    """Login form with validation"""
    
    username_or_email = StringField('Username or Email', validators=[
        DataRequired(message="Please enter your username or email"),
        Length(min=3, max=120, message="Invalid input length")
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message="Please enter your password")
    ])
    
    remember_me = BooleanField('Remember Me')
    
    submit = SubmitField('Sign In')
    
    def validate_username_or_email(self, field):
        """Sanitize input to prevent injection attacks"""
        # Remove any potentially dangerous characters
        sanitized = re.sub(r'[<>"\';]', '', field.data)
        if sanitized != field.data:
            raise ValidationError("Invalid characters in input")


class RegistrationForm(FlaskForm):
    """Registration form with comprehensive validation"""
    
    username = StringField('Username', validators=[
        DataRequired(message="Username is required"),
        Length(min=3, max=64, message="Username must be between 3 and 64 characters"),
        Regexp('^[A-Za-z0-9_]+$', message="Username can only contain letters, numbers, and underscores")
    ])
    
    email = StringField('Email', validators=[
        DataRequired(message="Email is required"),
        Email(message="Please enter a valid email address"),
        Length(max=120, message="Email is too long")
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required"),
        Length(min=8, message="Password must be at least 8 characters")
    ])
    
    password_confirm = PasswordField('Confirm Password', validators=[
        DataRequired(message="Please confirm your password"),
        EqualTo('password', message="Passwords must match")
    ])
    
    accept_terms = BooleanField('I accept the Terms of Service', validators=[
        DataRequired(message="You must accept the terms to register")
    ])
    
    submit = SubmitField('Create Account')
    
    def validate_username(self, field):
        """Check if username is already taken"""
        user = User.query.filter_by(username=field.data.lower()).first()
        if user:
            raise ValidationError("This username is already taken")
    
    def validate_email(self, field):
        """Check if email is already registered"""
        user = User.query.filter_by(email=field.data.lower()).first()
        if user:
            raise ValidationError("This email is already registered")
    
    def validate_password(self, field):
        """Validate password meets security requirements"""
        password = field.data
        
        if not re.search(r'[A-Z]', password):
            raise ValidationError("Password must contain at least one uppercase letter")
        
        if not re.search(r'[a-z]', password):
            raise ValidationError("Password must contain at least one lowercase letter")
        
        if not re.search(r'\d', password):
            raise ValidationError("Password must contain at least one number")
        
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            raise ValidationError("Password must contain at least one special character")


class ForgotPasswordForm(FlaskForm):
    """Forgot password form"""
    
    email = StringField('Email', validators=[
        DataRequired(message="Please enter your email"),
        Email(message="Please enter a valid email address")
    ])
    
    submit = SubmitField('Send Reset Link')


class ResetPasswordForm(FlaskForm):
    """Reset password form"""
    
    password = PasswordField('New Password', validators=[
        DataRequired(message="Password is required"),
        Length(min=8, message="Password must be at least 8 characters")
    ])
    
    password_confirm = PasswordField('Confirm New Password', validators=[
        DataRequired(message="Please confirm your password"),
        EqualTo('password', message="Passwords must match")
    ])
    
    submit = SubmitField('Reset Password')
    
    def validate_password(self, field):
        """Validate password meets security requirements"""
        password = field.data
        
        if not re.search(r'[A-Z]', password):
            raise ValidationError("Password must contain at least one uppercase letter")
        
        if not re.search(r'[a-z]', password):
            raise ValidationError("Password must contain at least one lowercase letter")
        
        if not re.search(r'\d', password):
            raise ValidationError("Password must contain at least one number")
        
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            raise ValidationError("Password must contain at least one special character")
