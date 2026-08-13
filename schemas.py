from pydantic import BaseModel, ConfigDict, EmailStr

def validate_password_strength(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Mật khẩu phải có tối thiểu 8 ký tự")

    if not any(p.isupper() for p in password):
        raise ValueError("Mật khẩu phải có ít nhất một chữ hoa")

    if not any(p.islower() for p in password):
        raise ValueError("Mật khẩu phải có ít nhất một chữ thường")

    if not any(p.isdigit() for p in password):
        raise ValueError("Mật khẩu phải có ít nhất một chữ số")

    return password


class RegisterRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    email: EmailStr
    password: str
    full_name: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class UserOut(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)

class RegisterResponse(BaseModel):
    message: str
    data: UserOut


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int