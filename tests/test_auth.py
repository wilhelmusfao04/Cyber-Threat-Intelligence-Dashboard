"""
Unit tests for the Flask Login Application
Tests authentication, security features, and form validation
"""

import unittest
from datetime import datetime, timedelta
from app import create_app
from models import db, User, LoginHistory


class TestConfig:
    """Test configuration"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False
    SECRET_KEY = 'test-secret-key'
    SESSION_COOKIE_SECURE = False


class BaseTestCase(unittest.TestCase):
    """Base test case with common setup and teardown"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.app = create_app('testing')
        self.app.config.from_object(TestConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()
        
        # Create test user
        self.test_user = User(
            username='testuser',
            email='test@example.com'
        )
        self.test_user.set_password('TestPass123!')
        db.session.add(self.test_user)
        db.session.commit()
    
    def tearDown(self):
        """Clean up after tests"""
        db.session.remove()
        db.drop_all()
        self.app_context.pop()


class TestUserModel(BaseTestCase):
    """Tests for the User model"""
    
    def test_password_hashing(self):
        """Test that passwords are properly hashed"""
        user = User(username='hashtest', email='hash@test.com')
        user.set_password('SecurePass123!')
        
        # Password should not be stored in plain text
        self.assertNotEqual(user.password_hash, 'SecurePass123!')
        
        # Password verification should work
        self.assertTrue(user.check_password('SecurePass123!'))
        self.assertFalse(user.check_password('WrongPassword123!'))
    
    def test_password_validation(self):
        """Test password validation requirements"""
        # Too short
        is_valid, error = User.validate_password('Short1!')
        self.assertFalse(is_valid)
        self.assertIn('8 characters', error)
        
        # No uppercase
        is_valid, error = User.validate_password('lowercase123!')
        self.assertFalse(is_valid)
        self.assertIn('uppercase', error)
        
        # No lowercase
        is_valid, error = User.validate_password('UPPERCASE123!')
        self.assertFalse(is_valid)
        self.assertIn('lowercase', error)
        
        # No number
        is_valid, error = User.validate_password('NoNumbers!')
        self.assertFalse(is_valid)
        self.assertIn('number', error)
        
        # No special character
        is_valid, error = User.validate_password('NoSpecial123')
        self.assertFalse(is_valid)
        self.assertIn('special', error)
        
        # Valid password
        is_valid, error = User.validate_password('ValidPass123!')
        self.assertTrue(is_valid)
        self.assertIsNone(error)
    
    def test_account_lockout(self):
        """Test account lockout after failed attempts"""
        user = self.test_user
        
        # Should not be locked initially
        self.assertFalse(user.is_locked())
        
        # Record 5 failed attempts
        for _ in range(5):
            user.record_failed_login()
        
        # Account should now be locked
        self.assertTrue(user.is_locked())
        self.assertEqual(user.failed_login_attempts, 5)
    
    def test_account_unlock(self):
        """Test unlocking an account"""
        user = self.test_user
        
        # Lock the account
        user.lock_account()
        self.assertTrue(user.is_locked())
        
        # Unlock the account
        user.unlock_account()
        self.assertFalse(user.is_locked())
        self.assertEqual(user.failed_login_attempts, 0)
    
    def test_reset_token_generation(self):
        """Test password reset token generation and verification"""
        user = self.test_user
        
        # Generate token
        token = user.generate_reset_token()
        self.assertIsNotNone(token)
        self.assertIsNotNone(user.reset_token_expiry)
        
        # Verify valid token
        self.assertTrue(user.verify_reset_token(token))
        
        # Verify invalid token
        self.assertFalse(user.verify_reset_token('invalid-token'))
        
        # Clear token
        user.clear_reset_token()
        self.assertIsNone(user.reset_token)
    
    def test_successful_login_recording(self):
        """Test recording successful login"""
        user = self.test_user
        user.failed_login_attempts = 3
        
        user.record_successful_login('127.0.0.1')
        
        self.assertEqual(user.failed_login_attempts, 0)
        self.assertEqual(user.last_login_ip, '127.0.0.1')
        self.assertIsNotNone(user.last_login)


class TestAuthentication(BaseTestCase):
    """Tests for authentication routes"""
    
    def test_login_page_loads(self):
        """Test that login page loads correctly"""
        response = self.client.get('/auth/login')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Sign In', response.data)
    
    def test_register_page_loads(self):
        """Test that register page loads correctly"""
        response = self.client.get('/auth/register')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Create Account', response.data)
    
    def test_successful_login(self):
        """Test successful login"""
        response = self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'TestPass123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Welcome', response.data)
    
    def test_login_with_email(self):
        """Test login with email address"""
        response = self.client.post('/auth/login', data={
            'username_or_email': 'test@example.com',
            'password': 'TestPass123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Welcome', response.data)
    
    def test_login_invalid_password(self):
        """Test login with invalid password"""
        response = self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'WrongPassword123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Invalid', response.data)
    
    def test_login_nonexistent_user(self):
        """Test login with nonexistent user"""
        response = self.client.post('/auth/login', data={
            'username_or_email': 'nonexistent',
            'password': 'SomePassword123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Invalid', response.data)
    
    def test_logout(self):
        """Test logout functionality"""
        # First login
        self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'TestPass123!',
            'remember_me': False
        })
        
        # Then logout
        response = self.client.get('/auth/logout', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'logged out', response.data)
    
    def test_registration(self):
        """Test user registration"""
        response = self.client.post('/auth/register', data={
            'username': 'newuser',
            'email': 'newuser@example.com',
            'password': 'NewUserPass123!',
            'password_confirm': 'NewUserPass123!',
            'accept_terms': True
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        
        # Check user was created
        user = User.query.filter_by(username='newuser').first()
        self.assertIsNotNone(user)
        self.assertEqual(user.email, 'newuser@example.com')
    
    def test_registration_duplicate_username(self):
        """Test registration with existing username"""
        response = self.client.post('/auth/register', data={
            'username': 'testuser',  # Already exists
            'email': 'another@example.com',
            'password': 'AnotherPass123!',
            'password_confirm': 'AnotherPass123!',
            'accept_terms': True
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'already taken', response.data)
    
    def test_registration_duplicate_email(self):
        """Test registration with existing email"""
        response = self.client.post('/auth/register', data={
            'username': 'anotheruser',
            'email': 'test@example.com',  # Already exists
            'password': 'AnotherPass123!',
            'password_confirm': 'AnotherPass123!',
            'accept_terms': True
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'already registered', response.data)


class TestProtectedRoutes(BaseTestCase):
    """Tests for protected routes"""
    
    def test_dashboard_requires_login(self):
        """Test that dashboard requires authentication"""
        response = self.client.get('/dashboard', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Sign In', response.data)
    
    def test_dashboard_accessible_when_logged_in(self):
        """Test dashboard access when logged in"""
        # Login first
        self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'TestPass123!',
            'remember_me': False
        })
        
        # Access dashboard
        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Welcome', response.data)


class TestAccountLockout(BaseTestCase):
    """Tests for account lockout functionality"""
    
    def test_account_lockout_after_failed_attempts(self):
        """Test that account gets locked after multiple failed attempts"""
        # Attempt login with wrong password 5 times
        for i in range(5):
            response = self.client.post('/auth/login', data={
                'username_or_email': 'testuser',
                'password': 'WrongPassword123!',
                'remember_me': False
            }, follow_redirects=True)
        
        # 6th attempt should show locked message
        response = self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'WrongPassword123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertIn(b'locked', response.data.lower())
    
    def test_locked_account_cannot_login(self):
        """Test that locked account cannot login even with correct password"""
        # Lock the account
        self.test_user.lock_account()
        
        response = self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'TestPass123!',
            'remember_me': False
        }, follow_redirects=True)
        
        self.assertIn(b'locked', response.data.lower())


class TestPasswordReset(BaseTestCase):
    """Tests for password reset functionality"""
    
    def test_forgot_password_page_loads(self):
        """Test that forgot password page loads"""
        response = self.client.get('/auth/forgot-password')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Forgot Password', response.data)
    
    def test_forgot_password_request(self):
        """Test password reset request"""
        response = self.client.post('/auth/forgot-password', data={
            'email': 'test@example.com'
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        # Should show success message regardless of email existence
        self.assertIn(b'reset link', response.data.lower())
    
    def test_reset_password_with_valid_token(self):
        """Test password reset with valid token"""
        # Generate reset token
        token = self.test_user.generate_reset_token()
        
        # Access reset page
        response = self.client.get(f'/auth/reset-password/{token}')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Reset Password', response.data)
        
        # Submit new password
        response = self.client.post(f'/auth/reset-password/{token}', data={
            'password': 'NewSecurePass123!',
            'password_confirm': 'NewSecurePass123!'
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        
        # Verify password was changed
        self.assertTrue(self.test_user.check_password('NewSecurePass123!'))
    
    def test_reset_password_with_invalid_token(self):
        """Test password reset with invalid token"""
        response = self.client.get('/auth/reset-password/invalid-token', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Invalid', response.data)


class TestLoginHistory(BaseTestCase):
    """Tests for login audit logging"""
    
    def test_successful_login_logged(self):
        """Test that successful logins are logged"""
        self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'TestPass123!',
            'remember_me': False
        })
        
        # Check login history
        history = LoginHistory.query.filter_by(
            username_attempted='testuser',
            success=True
        ).first()
        
        self.assertIsNotNone(history)
    
    def test_failed_login_logged(self):
        """Test that failed logins are logged"""
        self.client.post('/auth/login', data={
            'username_or_email': 'testuser',
            'password': 'WrongPassword123!',
            'remember_me': False
        })
        
        # Check login history
        history = LoginHistory.query.filter_by(
            username_attempted='testuser',
            success=False
        ).first()
        
        self.assertIsNotNone(history)


class TestInputValidation(BaseTestCase):
    """Tests for input validation and sanitization"""
    
    def test_xss_prevention_in_username(self):
        """Test XSS prevention in username"""
        response = self.client.post('/auth/login', data={
            'username_or_email': '<script>alert("xss")</script>',
            'password': 'TestPass123!',
            'remember_me': False
        }, follow_redirects=True)
        
        # XSS should not be present in response
        self.assertNotIn(b'<script>', response.data)
    
    def test_sql_injection_prevention(self):
        """Test SQL injection prevention"""
        # Try SQL injection in username
        response = self.client.post('/auth/login', data={
            'username_or_email': "admin' OR '1'='1",
            'password': 'TestPass123!',
            'remember_me': False
        }, follow_redirects=True)
        
        # Should not bypass authentication
        self.assertIn(b'Invalid', response.data)


if __name__ == '__main__':
    unittest.main()
