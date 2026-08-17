from fastapi import APIRouter, Depends, HTTPException, Header
from sqlalchemy.orm import Session
import jwt

from core.database import get_db
from core.security import create_access_token, decode_access_token

from schemas.auth import (
    RegisterRequest,
    LoginRequest,
    TokenResponse,
    ProfileResponse
)

from services.auth import (
    register_user,
    authenticate_user
)


router = APIRouter(
    prefix="/api"
)


@router.post("/register")
def register(
    data: RegisterRequest,
    db: Session = Depends(get_db)
):
    user = register_user(
        db,
        data.username,
        data.password
    )

    if not user:
        raise HTTPException(
            status_code=400,
            detail="Username already exists"
        )

    return {
        "message": "Register successfully",
        "username": user.username
    }


@router.post(
    "/login",
    response_model=TokenResponse
)
def login(
    data: LoginRequest,
    db: Session = Depends(get_db)
):
    user = authenticate_user(
        db,
        data.username,
        data.password
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    token = create_access_token(
        user.username
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }


@router.get(
    "/profile",
    response_model=ProfileResponse
)
def profile(
    authorization: str = Header(None)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    token = authorization.split(" ")[1]

    try:
        payload = decode_access_token(token)

        username = payload.get("sub")

        if not username:
            raise HTTPException(
                status_code=401,
                detail="Unauthorized"
            )

        return {
            "message": f"Welcome, {username}!"
        }

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Token has expired"
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )