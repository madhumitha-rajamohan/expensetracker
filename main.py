import urllib.parse
import bcrypt
from datetime import datetime, timedelta
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from jose import jwt
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

# --- 1. DATABASE CONFIG ---
DB_PASS = urllib.parse.quote_plus("diwakar")
DATABASE_URL = f"postgresql://postgres:{DB_PASS}@localhost:5432/finance_db"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- 2. MODELS ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True)
    hashed_password = Column(String)
    expenses = relationship("Expense", back_populates="owner")

class Expense(Base):
    __tablename__ = "expenses"
    id = Column(Integer, primary_key=True, index=True)
    item = Column(String)
    amount = Column(Float)
    category = Column(String)
    owner_id = Column(Integer, ForeignKey("users.id"))
    owner = relationship("User", back_populates="expenses")

Base.metadata.create_all(bind=engine)

# --- 3. SECURITY ---
SECRET_KEY = "fintech_ultra_99"
ALGORITHM = "HS256"

def get_password_hash(password: str):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain, hashed):
    return bcrypt.checkpw(plain.encode('utf-8'), hashed.encode('utf-8'))

# --- 4. APP SETUP ---
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

class UserSchema(BaseModel):
    username: str
    password: str

class ExpenseCreate(BaseModel):
    item: str
    amount: float
    category: str

# --- 5. ROUTES ---

@app.post("/register")
def register(user: UserSchema, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == user.username).first():
        raise HTTPException(status_code=400, detail="User exists")
    new_user = User(username=user.username, hashed_password=get_password_hash(user.password))
    db.add(new_user)
    db.commit()
    return {"message": "Success"}

@app.post("/login")
def login(user: UserSchema, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.username == user.username).first()
    if not db_user or not verify_password(user.password, db_user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid Credentials")
    token = jwt.encode({"sub": db_user.username, "exp": datetime.utcnow() + timedelta(hours=1)}, SECRET_KEY, algorithm=ALGORITHM)
    return {"access_token": token}

@app.post("/add-expense")
def add_expense(expense: ExpenseCreate, token: str, db: Session = Depends(get_db)):
    try:
        clean_token = token.strip('"').strip("'")
        payload = jwt.decode(clean_token, SECRET_KEY, algorithms=[ALGORITHM])
        user = db.query(User).filter(User.username == payload.get("sub")).first()
        new_exp = Expense(**expense.dict(), owner_id=user.id)
        db.add(new_exp)
        db.commit()
        return {"message": "Added"}
    except:
        raise HTTPException(status_code=401, detail="Invalid Session")

@app.get("/dashboard")
def dashboard(token: str, db: Session = Depends(get_db)):
    try:
        clean_token = token.strip('"').strip("'")
        payload = jwt.decode(clean_token, SECRET_KEY, algorithms=[ALGORITHM])
        user = db.query(User).filter(User.username == payload.get("sub")).first()
        return {
            "user": user.username,
            "total_spent": sum(e.amount for e in user.expenses), # Dashboard key fix
            "expenses": user.expenses
        }
    except:
        raise HTTPException(status_code=401, detail="Invalid Session")