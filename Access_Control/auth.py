import datetime

import jwt
import pyotp

SECRET_KEY = "secret123"

users = {
    "admin": {
        "password": "123",
        "role": "admin",
        "level": "high",
        "otp_secret": pyotp.random_base32(),
    },
    "staff": {
        "password": "123",
        "role": "staff",
        "level": "medium",
        "otp_secret": pyotp.random_base32(),
    },
}


def authenticate_user(username, password):
    user = users.get(username)
    if user and user["password"] == password:
        return user
    return None


def generate_token(username):
    user = users[username]
    payload = {
        "user": username,
        "role": user["role"],
        "level": user["level"],
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def verify_otp(username, otp):
    totp = pyotp.TOTP(users[username]["otp_secret"])
    return totp.verify(otp, valid_window=1)


def get_current_otp(username):
    totp = pyotp.TOTP(users[username]["otp_secret"])
    return totp.now()
