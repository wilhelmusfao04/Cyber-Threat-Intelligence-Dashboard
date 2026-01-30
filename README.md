# Flask Secure Login Application

A production-ready, secure authentication system built with Flask.

## Features

### Security Features
- **Password Hashing**: PBKDF2 with SHA-256 (16-byte salt)
- **CSRF Protection**: Flask-WTF CSRF tokens on all forms
- **Rate Limiting**: Prevents brute-force attacks
- **Account Lockout**: 5 failed attempts = 15-minute lockout
- **SQL Injection Prevention**: Parameterized queries via SQLAlchemy ORM
- **XSS Protection**: Content Security Policy headers, input sanitization
- **Secure Sessions**: HTTPOnly, Secure, SameSite cookies
- **HTTPS Enforcement**: Flask-Talisman in production

### Authentication Features
- Username/email login
- User registration with validation
- Password reset via email token
- Remember me functionality
- Session timeout (30 minutes)
- Audit logging for all login attempts

### UI Features
- Clean, responsive design
- Password visibility toggle
- Real-time password strength indicator
- Password requirement checklist
- Flash message notifications
- Loading states during form submission

## Project Structure

```
flask_login_app/
├── app.py                 # Main application factory
├── config.py              # Configuration settings
├── models.py              # Database models (User, LoginHistory)
├── forms.py               # WTForms for validation
├── requirements.txt       # Python dependencies
├── routes/
│   ├── __init__.py
│   ├── auth.py            # Authentication routes
│   └── main.py            # Main routes (dashboard, home)
├── templates/
│   ├── base.html          # Base template
│   ├── login.html         # Login page
│   ├── register.html      # Registration page
│   ├── forgot_password.html
│   ├── reset_password.html
│   ├── index.html         # Home page
│   ├── dashboard.html     # Protected dashboard
│   └── errors/
│       ├── 400.html
│       ├── 401.html
│       ├── 403.html
│       ├── 404.html
│       ├── 429.html
│       └── 500.html
├── static/
│   ├── css/
│   │   └── style.css      # Main stylesheet
│   └── js/
│       └── main.js        # JavaScript functionality
└── tests/
    ├── __init__.py
    └── test_auth.py       # Unit tests
```

## Installation

1. **Clone and navigate to the project:**
   ```bash
   cd flask_login_app
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv venv
   
   # Windows
   venv\Scripts\activate
   
   # Linux/Mac
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set environment variables (optional):**
   ```bash
   # Create .env file
   SECRET_KEY=your-super-secret-key-here
   FLASK_ENV=development
   ```

5. **Run the application:**
   ```bash
   python app.py
   ```

6. **Access the application:**
   Open http://127.0.0.1:5000 in your browser

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | Secret key for sessions/CSRF | Auto-generated (change in production!) |
| `DATABASE_URL` | Database connection string | `sqlite:///app.db` |
| `FLASK_ENV` | Environment mode | `development` |
| `MAIL_SERVER` | SMTP server for password reset | `smtp.gmail.com` |
| `MAIL_PORT` | SMTP port | `587` |
| `MAIL_USERNAME` | SMTP username | None |
| `MAIL_PASSWORD` | SMTP password | None |

### Security Configuration

Edit `config.py` to customize:
- `MAX_LOGIN_ATTEMPTS`: Number of failed attempts before lockout (default: 5)
- `LOCKOUT_DURATION`: Lockout duration (default: 15 minutes)
- `PERMANENT_SESSION_LIFETIME`: Session timeout (default: 30 minutes)
- `REMEMBER_COOKIE_DURATION`: Remember me duration (default: 14 days)

## Password Requirements

Passwords must meet ALL of the following:
- Minimum 8 characters
- At least one uppercase letter (A-Z)
- At least one lowercase letter (a-z)
- At least one number (0-9)
- At least one special character (!@#$%^&*(),.?":{}|<>)

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage report
python -m pytest tests/ --cov=. --cov-report=html
```

## Production Deployment

1. **Set production environment:**
   ```bash
   export FLASK_ENV=production
   export SECRET_KEY=your-very-long-random-secret-key
   ```

2. **Use a production WSGI server:**
   ```bash
   gunicorn -w 4 -b 0.0.0.0:8000 app:app
   ```

3. **Configure HTTPS:**
   - Use a reverse proxy (nginx/Apache) with SSL certificates
   - Flask-Talisman will enforce HTTPS in production

4. **Use a production database:**
   ```bash
   export DATABASE_URL=postgresql://user:pass@host/dbname
   ```

## Security Checklist for Production

- [ ] Change `SECRET_KEY` to a strong, random value
- [ ] Enable HTTPS (SSL/TLS certificates)
- [ ] Use a production database (PostgreSQL/MySQL)
- [ ] Set `SESSION_COOKIE_SECURE = True`
- [ ] Configure proper CORS settings if needed
- [ ] Set up log monitoring for security events
- [ ] Enable rate limiting on your reverse proxy
- [ ] Regular security updates for dependencies
- [ ] Configure email for password reset functionality

## API Endpoints

| Endpoint | Method | Description | Auth Required |
|----------|--------|-------------|---------------|
| `/` | GET | Home page | No |
| `/auth/login` | GET, POST | Login page | No |
| `/auth/logout` | GET | Logout | Yes |
| `/auth/register` | GET, POST | Registration | No |
| `/auth/forgot-password` | GET, POST | Request password reset | No |
| `/auth/reset-password/<token>` | GET, POST | Reset password | No |
| `/dashboard` | GET | User dashboard | Yes |

## License

MIT License - feel free to use this in your projects!

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Write/update tests
5. Submit a pull request
