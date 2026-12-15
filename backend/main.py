import os, secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import jwt, JWTError
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import create_engine, String, Integer, DateTime, ForeignKey, Text, select, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DATABASE_URL = os.environ["DATABASE_URL"]
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
SECRET_KEY = os.environ["JWT_SECRET"]
ADMIN_EMAIL = os.environ["ADMIN_EMAIL"].lower()
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
ALGORITHM = "HS256"
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
pwd = CryptContext(schemes=["argon2"], deprecated="auto")
oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

class Base(DeclarativeBase): pass
class User(Base):
    __tablename__="users"
    id: Mapped[int]=mapped_column(primary_key=True)
    email: Mapped[str]=mapped_column(String(255), unique=True, index=True)
    full_name: Mapped[str]=mapped_column(String(120))
    password_hash: Mapped[str]=mapped_column(String(255))
    role: Mapped[str]=mapped_column(String(20), default="customer")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=lambda:datetime.now(timezone.utc))
class Order(Base):
    __tablename__="orders"
    id: Mapped[int]=mapped_column(primary_key=True)
    customer_name: Mapped[str]=mapped_column(String(120))
    phone: Mapped[str]=mapped_column(String(30))
    service: Mapped[str]=mapped_column(String(120))
    details: Mapped[str]=mapped_column(Text, default="")
    status: Mapped[str]=mapped_column(String(30), default="new")
    amount: Mapped[int]=mapped_column(Integer, default=0)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=lambda:datetime.now(timezone.utc))

Base.metadata.create_all(engine)
def get_db():
    db=SessionLocal()
    try: yield db
    finally: db.close()
def token_for(user):
    exp=datetime.now(timezone.utc)+timedelta(hours=12)
    return jwt.encode({"sub":str(user.id),"role":user.role,"exp":exp},SECRET_KEY,algorithm=ALGORITHM)
def current_user(token:str=Depends(oauth2), db:Session=Depends(get_db)):
    try: uid=int(jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHM])["sub"])
    except (JWTError,ValueError,KeyError): raise HTTPException(401,"Invalid or expired token")
    user=db.get(User,uid)
    if not user: raise HTTPException(401,"User not found")
    return user
def admin(user:User=Depends(current_user)):
    if user.role!="admin": raise HTTPException(403,"Admin access required")
    return user

app=FastAPI(title="BD77 Digital Pro API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["https://bd77-digital-pro.onrender.com"],allow_credentials=True,allow_methods=["GET","POST","PATCH"],allow_headers=["Authorization","Content-Type"])
@app.on_event("startup")
def bootstrap_admin():
    with SessionLocal() as db:
        user=db.scalar(select(User).where(User.email==ADMIN_EMAIL))
        if not user:
            db.add(User(email=ADMIN_EMAIL,full_name="BD77 Admin",password_hash=pwd.hash(ADMIN_PASSWORD),role="admin")); db.commit()
@app.get("/health")
def health(): return {"status":"ok","service":"BD77 Digital Pro API"}
class RegisterIn(BaseModel):
    full_name:str=Field(min_length=2,max_length=120)
    email:EmailStr
    password:str=Field(min_length=10,max_length=128)
class OrderIn(BaseModel):
    customer_name:str=Field(min_length=2,max_length=120)
    phone:str=Field(min_length=6,max_length=30)
    service:str=Field(min_length=2,max_length=120)
    details:str=Field(default="",max_length=3000)
class StatusIn(BaseModel):
    status:str
    amount:int=Field(default=0,ge=0,le=100000000)
@app.post("/api/auth/register")
def register(data:RegisterIn,db:Session=Depends(get_db)):
    email=str(data.email).lower()
    if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,"Email already registered")
    user=User(email=email,full_name=data.full_name,password_hash=pwd.hash(data.password),role="customer")
    db.add(user);db.commit();db.refresh(user)
    return {"access_token":token_for(user),"token_type":"bearer","role":user.role}
@app.post("/api/auth/login")
def login(form:OAuth2PasswordRequestForm=Depends(),db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==form.username.lower()))
    if not user or not pwd.verify(form.password,user.password_hash): raise HTTPException(401,"Incorrect email or password")
    return {"access_token":token_for(user),"token_type":"bearer","role":user.role}
@app.post("/api/orders",status_code=201)
def create_order(data:OrderIn,db:Session=Depends(get_db)):
    order=Order(**data.model_dump());db.add(order);db.commit();db.refresh(order)
    return {"id":order.id,"status":order.status,"message":"Order received"}
@app.get("/api/admin/summary")
def summary(db:Session=Depends(get_db),_:User=Depends(admin)):
    return {"orders":db.scalar(select(func.count(Order.id))) or 0,"customers":db.scalar(select(func.count(User.id)).where(User.role=="customer")) or 0,"earnings":db.scalar(select(func.coalesce(func.sum(Order.amount),0)).where(Order.status=="completed")) or 0,"new_orders":db.scalar(select(func.count(Order.id)).where(Order.status=="new")) or 0}
@app.get("/api/admin/orders")
def orders(db:Session=Depends(get_db),_:User=Depends(admin)):
    rows=db.scalars(select(Order).order_by(Order.created_at.desc()).limit(500)).all()
    return [{"id":x.id,"customer_name":x.customer_name,"phone":x.phone,"service":x.service,"details":x.details,"status":x.status,"amount":x.amount,"created_at":x.created_at.isoformat()} for x in rows]
@app.patch("/api/admin/orders/{order_id}")
def update_order(order_id:int,data:StatusIn,db:Session=Depends(get_db),_:User=Depends(admin)):
    if data.status not in {"new","in_progress","completed","cancelled"}: raise HTTPException(422,"Invalid status")
    order=db.get(Order,order_id)
    if not order: raise HTTPException(404,"Order not found")
    order.status=data.status;order.amount=data.amount;db.commit()
    return {"id":order.id,"status":order.status,"amount":order.amount}
@app.get("/")
def root(): return {"name":"BD77 Digital Pro API","docs":"/docs","health":"/health"}
