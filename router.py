from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from database import get_db
from schemas import (RegisterRequest, RegisterResponse, UserOut,LoginRequest, TokenResponse,)
import service

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    new_user = service.register_user(db, payload)
    return RegisterResponse(
        message="Đăng ký tài khoản thành công",
        data=UserOut.model_validate(new_user),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    access_token = service.authenticate_user(db, payload)
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=service.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.get("/me", response_model=UserOut)
def get_me(authorization: str | None = Header(None, alias="Authorization"),db: Session = Depends(get_db),):
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu Header Authorization",
        )

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Định dạng Header phải là 'Bearer <token>'",
        )

    token = parts[1]
    current_user = service.get_current_user(db, token)
    return UserOut.model_validate(current_user)