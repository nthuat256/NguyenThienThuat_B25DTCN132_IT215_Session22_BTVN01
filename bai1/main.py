from fastapi import FastAPI

from core.database import Base, engine
from models.user import User
from routers.auth import router


Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="DevConnect Authentication API"
)


app.include_router(router)