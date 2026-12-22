# Secure Login Validation Using Python

This program demonstrates secure login validation using email
validation, bcrypt password hashing, rate limiting, and exception
handling. It follows PEP 8 style guidelines.

## 1. Install the bcrypt library

``` bash
pip install bcrypt
```

## 2. Python code

``` python
import re
import bcrypt
import time

# Store registered users (email: hashed password)
users = {}

# Track failed login attempts
login_attempts = {}

MAX_ATTEMPTS = 5
LOCK_TIME = 60


def validate_email(email):
    """Validate email format using regular expressions."""
    pattern = r'^[\w.-]+@[\w.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def hash_password(password):
    """Hash password securely using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode(), salt)


def register_user(email, password):
    """Register a user with a securely hashed password."""
    if not validate_email(email):
        return "Invalid email format."

    if not password or len(password) < 8:
        return "Password must contain at least 8 characters."

    if len(password.encode("utf-8")) > 72:
        return "Password exceeds bcrypt's 72-byte limit."

    if email.lower() in users:
        return "User already exists."

    users[email.lower()] = hash_password(password)
    return "Registration successful."


def validate_login(email, password):
    """
    Validate user login credentials securely.

    Parameters:
        email (str): User's email address.
        password (str): User's password.

    Returns:
        str: Login success or appropriate error message.
    """
    try:
        if not isinstance(email, str) or not isinstance(password, str):
            return "Invalid input."

        if not email or not password:
            return "Email and password are required."

        email = email.strip().lower()

        if not validate_email(email):
            return "Invalid email or password."

        if len(password.encode("utf-8")) > 72:
            return "Invalid email or password."

        current_time = time.time()

        # Check rate limiting
        attempts, last_attempt = login_attempts.get(
            email, (0, 0)
        )

        if attempts >= MAX_ATTEMPTS:
            if current_time - last_attempt < LOCK_TIME:
                return "Too many attempts. Try again later."

            login_attempts[email] = (0, 0)

        # Check whether user exists
        stored_hash = users.get(email)

        if stored_hash is None:
            login_attempts[email] = (
                attempts + 1, current_time
            )
            return "Invalid email or password."

        # Verify password using bcrypt
        if bcrypt.checkpw(
            password.encode("utf-8"), stored_hash
        ):
            login_attempts.pop(email, None)
            return "Login successful!"

        # Record failed attempt
        login_attempts[email] = (
            attempts + 1, current_time
        )

        return "Invalid email or password."

    except (ValueError, TypeError, UnicodeError):
        return "Invalid input."

    except Exception:
        return "Login temporarily unavailable."


# Example usage
print(register_user("student@gmail.com", "SecurePass123"))

print(validate_login("student@gmail.com", "SecurePass123"))

print(validate_login("student@gmail.com", "WrongPass123"))
```

## 3. Explanation of important features

  -----------------------------------------------------------------------
  Feature                             Explanation
  ----------------------------------- -----------------------------------
  Email validation                    Uses regular expressions to check
                                      email format.

  Password validation                 Checks that the password is not
                                      empty and has at least 8
                                      characters.

  Bcrypt hashing                      Converts passwords into secure
                                      password hashes.

  Salt rounds 12                      Uses 12 bcrypt cost rounds for
                                      password hashing.

  Rate limiting                       Allows a maximum of 5 failed
                                      attempts within the lockout period.

  Error handling                      Handles invalid inputs and
                                      unexpected errors.

  PEP 8                               Uses readable variable names,
                                      indentation, and function
                                      structure.
  -----------------------------------------------------------------------

## 4. Sample output

Successful registration:

``` text
Registration successful.
```

Correct credentials:

``` text
Login successful!
```

Incorrect password:

``` text
Invalid email or password.
```

Too many failed attempts:

``` text
Too many attempts. Try again later.
```

## 5. Security considerations

For a real-world application:

1.  Store password hashes in a secure database, never plain-text
    passwords.
2.  Use Redis or another shared storage system for rate limiting instead
    of an in-memory dictionary.
3.  Apply rate limits using both account and IP address.
4.  Use HTTPS to protect login requests.
5.  Consider additional protections such as multi-factor authentication.

**Important:** Bcrypt hashing is performed during registration. During
login, `bcrypt.checkpw()` verifies the entered password against the
stored hash.

## 6. Scoring rubric

  Evaluation criteria                 Marks
  ------------------------------- ---------
  Email and password validation          20
  Bcrypt password hashing                20
  Rate limiting                          20
  Error handling                         15
  PEP 8 coding standards                 10
  Documentation and docstrings           15
  **Total**                         **100**

This implementation covers the requirements in the sample prompt. For
production use, replace the in-memory rate limiter with persistent,
shared rate-limiting storage.
