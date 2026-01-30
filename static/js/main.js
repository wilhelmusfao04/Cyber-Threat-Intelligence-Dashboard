/**
 * Secure Flask Login - Main JavaScript
 * Handles UI interactions and form validation
 */

document.addEventListener('DOMContentLoaded', function() {
    // Auto-dismiss flash messages after 5 seconds
    const flashMessages = document.querySelectorAll('.flash-message');
    flashMessages.forEach(function(message) {
        setTimeout(function() {
            message.style.animation = 'slideOut 0.3s ease forwards';
            setTimeout(function() {
                message.remove();
            }, 300);
        }, 5000);
    });
    
    // Add slideOut animation
    const style = document.createElement('style');
    style.textContent = `
        @keyframes slideOut {
            from {
                opacity: 1;
                transform: translateY(0);
            }
            to {
                opacity: 0;
                transform: translateY(-10px);
            }
        }
    `;
    document.head.appendChild(style);
});

/**
 * Toggle password visibility
 * @param {string} inputId - The ID of the password input field
 */
function togglePassword(inputId) {
    const input = document.getElementById(inputId);
    const button = input.parentElement.querySelector('.password-toggle');
    const eyeOpen = button.querySelector('.eye-open');
    const eyeClosed = button.querySelector('.eye-closed');
    
    if (input.type === 'password') {
        input.type = 'text';
        eyeOpen.classList.add('hidden');
        eyeClosed.classList.remove('hidden');
    } else {
        input.type = 'password';
        eyeOpen.classList.remove('hidden');
        eyeClosed.classList.add('hidden');
    }
}

/**
 * Sanitize user input to prevent XSS
 * @param {string} input - The input string to sanitize
 * @returns {string} - Sanitized string
 */
function sanitizeInput(input) {
    const div = document.createElement('div');
    div.textContent = input;
    return div.innerHTML;
}

/**
 * Validate email format
 * @param {string} email - The email to validate
 * @returns {boolean} - True if valid email format
 */
function isValidEmail(email) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
}

/**
 * Validate password meets requirements
 * @param {string} password - The password to validate
 * @returns {object} - Object with validation results
 */
function validatePassword(password) {
    return {
        length: password.length >= 8,
        uppercase: /[A-Z]/.test(password),
        lowercase: /[a-z]/.test(password),
        number: /\d/.test(password),
        special: /[!@#$%^&*(),.?":{}|<>]/.test(password)
    };
}

/**
 * Calculate password strength score
 * @param {string} password - The password to evaluate
 * @returns {number} - Score from 0 to 5
 */
function getPasswordStrength(password) {
    const checks = validatePassword(password);
    return Object.values(checks).filter(Boolean).length;
}

// Session timeout warning (for logged-in users)
if (document.querySelector('.dashboard-container')) {
    let sessionTimeout;
    let warningTimeout;
    const SESSION_DURATION = 30 * 60 * 1000; // 30 minutes
    const WARNING_BEFORE = 5 * 60 * 1000; // 5 minutes before
    
    function resetSessionTimer() {
        clearTimeout(sessionTimeout);
        clearTimeout(warningTimeout);
        
        warningTimeout = setTimeout(function() {
            if (confirm('Your session will expire in 5 minutes. Would you like to stay logged in?')) {
                // Make a request to refresh the session
                fetch('/auth/refresh-session', { method: 'POST' })
                    .then(function() {
                        resetSessionTimer();
                    })
                    .catch(function() {
                        // Session refresh failed, will logout on timeout
                    });
            }
        }, SESSION_DURATION - WARNING_BEFORE);
        
        sessionTimeout = setTimeout(function() {
            window.location.href = '/auth/logout';
        }, SESSION_DURATION);
    }
    
    // Reset timer on user activity
    ['mousedown', 'keydown', 'scroll', 'touchstart'].forEach(function(event) {
        document.addEventListener(event, resetSessionTimer, { passive: true });
    });
    
    resetSessionTimer();
}

// Form validation enhancements
document.querySelectorAll('form.auth-form').forEach(function(form) {
    form.addEventListener('submit', function(e) {
        const submitBtn = form.querySelector('[type="submit"]');
        
        // Disable double submission
        if (submitBtn.classList.contains('loading')) {
            e.preventDefault();
            return;
        }
        
        // Validate required fields
        const requiredFields = form.querySelectorAll('[required]');
        let isValid = true;
        
        requiredFields.forEach(function(field) {
            if (!field.value.trim()) {
                isValid = false;
                field.classList.add('error');
            } else {
                field.classList.remove('error');
            }
        });
        
        if (!isValid) {
            e.preventDefault();
            return;
        }
    });
});

// Input field real-time validation feedback
document.querySelectorAll('.form-input').forEach(function(input) {
    input.addEventListener('blur', function() {
        const value = this.value.trim();
        
        if (this.hasAttribute('required') && !value) {
            this.classList.add('error');
        } else {
            this.classList.remove('error');
        }
        
        // Email validation
        if (this.type === 'email' && value && !isValidEmail(value)) {
            this.classList.add('error');
        }
    });
    
    input.addEventListener('input', function() {
        this.classList.remove('error');
    });
});

// Console security warning
console.log(
    '%c⚠️ Security Warning',
    'color: red; font-size: 24px; font-weight: bold;'
);
console.log(
    '%cThis is a browser feature intended for developers. If someone told you to copy-paste something here, it is likely a scam that could compromise your account.',
    'color: gray; font-size: 14px;'
);
