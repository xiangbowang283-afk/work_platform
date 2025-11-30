import uvicorn
import bcrypt  # 使用 bcrypt 直接處理密碼
import jwt     # 使用 PyJWT 處理 Token
import shutil  # 檔案操作
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Annotated

from fastapi import FastAPI, Depends, HTTPException, status, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles

from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey, Enum
from sqlalchemy.orm import sessionmaker, declarative_base, Session, relationship, joinedload
from pydantic import BaseModel, ConfigDict

# --- 1. 資料庫設定 ---
SQLALCHEMY_DATABASE_URL = "sqlite:///./platform.db"
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- 2. 設定上傳資料夾 ---
UPLOAD_DIRECTORY = "uploads"
upload_path = Path(UPLOAD_DIRECTORY)

# 安全建立資料夾：如果存在且是檔案則刪除，否則建立資料夾
if upload_path.exists():
    if upload_path.is_file():
        try:
            os.remove(upload_path)
            upload_path.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass # 忽略刪除錯誤
else:
    upload_path.mkdir(parents=True, exist_ok=True)

# --- 3. 安全性設定 ---
SECRET_KEY = "YOUR_SUPER_SECRET_KEY_CHANGE_ME"  # 請更換為安全的密鑰
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# --- 4. 資料庫模型 (Models) ---

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(Enum("client", "freelancer", name="user_roles"), nullable=False)

    # 委託人關聯
    projects_owned = relationship(
        "Project", 
        foreign_keys="[Project.owner_id]", 
        back_populates="owner"
    )
    
    # 接案人關聯
    bids = relationship("Bid", back_populates="freelancer")
    
    projects_assigned = relationship(
        "Project", 
        foreign_keys="[Project.selected_freelancer_id]", 
        back_populates="selected_freelancer"
    )

class Project(Base):
    __tablename__ = "projects"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True, nullable=False)
    description = Column(String)
    status = Column(String, default="open", nullable=False) # open, in_progress, submitted, completed
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    selected_freelancer_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    submission_file_url = Column(String, nullable=True)

    owner = relationship("User", foreign_keys=[owner_id], back_populates="projects_owned")
    selected_freelancer = relationship("User", foreign_keys=[selected_freelancer_id], back_populates="projects_assigned")
    bids = relationship("Bid", back_populates="project", cascade="all, delete-orphan")

class Bid(Base):
    __tablename__ = "bids"
    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    freelancer_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    amount = Column(Float, nullable=False)
    
    project = relationship("Project", back_populates="bids")
    freelancer = relationship("User", back_populates="bids")

# --- 5. Pydantic Schemas ---

class UserBase(BaseModel):
    username: str

class UserCreate(UserBase):
    password: str
    role: str 

class UserInDB(UserBase):
    id: int
    role: str
    model_config = ConfigDict(from_attributes=True)

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

class ProjectBase(BaseModel):
    title: str
    description: Optional[str] = None

class ProjectCreate(ProjectBase):
    pass

class ProjectUpdate(ProjectBase):
    pass

class ProjectInDB(ProjectBase):
    id: int
    owner_id: int
    status: str
    selected_freelancer_id: Optional[int] = None
    submission_file_url: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class BidBase(BaseModel):
    amount: float

class BidCreate(BidBase):
    pass

class BidInDB(BidBase):
    id: int
    project_id: int
    freelancer_id: int
    model_config = ConfigDict(from_attributes=True)

class BidInDBWithFreelancer(BidInDB):
    freelancer: UserInDB
    model_config = ConfigDict(from_attributes=True)

# --- 6. 輔助函式 (Auth & DB) ---

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_password_hash(password: str) -> str:
    password_bytes = password.encode('utf-8')
    # bcrypt 限制 72 bytes
    if len(password_bytes) > 72:
        password_bytes = password_bytes[:72]
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password_bytes, salt).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        password_bytes = plain_password.encode('utf-8')
        if len(password_bytes) > 72:
            password_bytes = password_bytes[:72]
        return bcrypt.checkpw(password_bytes, hashed_password.encode('utf-8'))
    except Exception:
        return False

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)], db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="無法驗證憑證",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except jwt.PyJWTError:
        raise credentials_exception
    
    user = db.query(User).filter(User.username == token_data.username).first()
    if user is None:
        raise credentials_exception
    return user

def get_current_client_user(current_user: Annotated[User, Depends(get_current_user)]):
    if current_user.role != "client":
        raise HTTPException(status_code=403, detail="權限不足：需要委託人身份")
    return current_user

def get_current_freelancer_user(current_user: Annotated[User, Depends(get_current_user)]):
    if current_user.role != "freelancer":
        raise HTTPException(status_code=403, detail="權限不足：需要接案人身份")
    return current_user

# --- 7. FastAPI App 初始化 ---

app = FastAPI()

# 確保資料庫表格建立 (關鍵位置)
Base.metadata.create_all(bind=engine)

# CORS 設定
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 掛載上傳目錄
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIRECTORY), name="uploads")

# --- 8. API 路由 ---

@app.post("/register", response_model=UserInDB)
def register(user: UserCreate, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == user.username).first():
        raise HTTPException(status_code=400, detail="此用戶名已被註冊")
    if user.role not in ["client", "freelancer"]:
        raise HTTPException(status_code=400, detail="無效的角色")
        
    db_user = User(
        username=user.username, 
        hashed_password=get_password_hash(user.password), 
        role=user.role
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

@app.post("/token", response_model=Token)
async def login_for_access_token(form_data: Annotated[OAuth2PasswordRequestForm, Depends()], db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用戶名或密碼不正確")
    
    access_token = create_access_token(
        data={"sub": user.username}, 
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/users/me", response_model=UserInDB)
async def read_users_me(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user

# --- 專案相關 API ---

@app.post("/projects/", response_model=ProjectInDB)
def create_project(project: ProjectCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_project = Project(**project.model_dump(), owner_id=current_user.id, status="open")
    db.add(db_project)
    db.commit()
    db.refresh(db_project)
    return db_project

@app.put("/projects/{project_id}", response_model=ProjectInDB)
def update_project(project_id: int, project_update: ProjectUpdate, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.owner_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    if db_project.status != "open": raise HTTPException(status_code=400, detail="專案已開始，無法修改")
    
    db_project.title = project_update.title
    db_project.description = project_update.description
    db.commit()
    db.refresh(db_project)
    return db_project

@app.get("/projects/", response_model=List[ProjectInDB])
def read_open_projects(db: Session = Depends(get_db)):
    return db.query(Project).filter(Project.status == "open").all()

@app.get("/projects/my", response_model=List[ProjectInDB])
def read_my_projects(db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    return db.query(Project).filter(Project.owner_id == current_user.id).order_by(Project.id.desc()).all()

@app.get("/projects/assigned", response_model=List[ProjectInDB])
def read_assigned_projects(db: Session = Depends(get_db), current_user: User = Depends(get_current_freelancer_user)):
    return db.query(Project).filter(Project.selected_freelancer_id == current_user.id).order_by(Project.id.desc()).all()

# --- 投標相關 API ---

@app.post("/projects/{project_id}/bid", response_model=BidInDB)
def create_bid(project_id: int, bid: BidCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_freelancer_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.status != "open": raise HTTPException(status_code=400, detail="此專案已關閉投標")
    
    if db.query(Bid).filter(Bid.project_id == project_id, Bid.freelancer_id == current_user.id).first():
        raise HTTPException(status_code=400, detail="您已經投標過此專案")

    db_bid = Bid(**bid.model_dump(), project_id=project_id, freelancer_id=current_user.id)
    db.add(db_bid)
    db.commit()
    db.refresh(db_bid)
    return db_bid

@app.get("/projects/{project_id}/bids", response_model=List[BidInDBWithFreelancer])
def read_project_bids(project_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.owner_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    
    return db.query(Bid).options(joinedload(Bid.freelancer)).filter(Bid.project_id == project_id).all()

@app.post("/bids/{bid_id}/accept", response_model=ProjectInDB)
def accept_bid(bid_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_bid = db.query(Bid).options(joinedload(Bid.project)).filter(Bid.id == bid_id).first()
    if not db_bid: raise HTTPException(status_code=404, detail="投標不存在")
    
    db_project = db_bid.project
    if db_project.owner_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    if db_project.status != "open": raise HTTPException(status_code=400, detail="專案狀態不是開放中")

    db_project.status = "in_progress"
    db_project.selected_freelancer_id = db_bid.freelancer_id
    db.commit()
    db.refresh(db_project)
    return db_project

# --- 結案與檔案上傳 API ---

@app.post("/projects/{project_id}/submit_file", response_model=ProjectInDB)
def submit_file_for_project(project_id: int, file: UploadFile = File(...), db: Session = Depends(get_db), current_user: User = Depends(get_current_freelancer_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.selected_freelancer_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    if db_project.status not in ["in_progress", "submitted"]: raise HTTPException(status_code=400, detail="專案不是在『進行中』狀態")

    try:
        safe_filename = f"{datetime.now(timezone.utc).timestamp()}_{file.filename.replace(' ', '_')}"
        file_path = upload_path / safe_filename
        with file_path.open("wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        db_project.status = "submitted"
        db_project.submission_file_url = f"/{UPLOAD_DIRECTORY}/{safe_filename}"
        db.commit()
        db.refresh(db_project)
        return db_project
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"檔案上傳失敗: {e}")
    finally:
        file.file.close()

@app.post("/projects/{project_id}/complete", response_model=ProjectInDB)
def complete_project(project_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.owner_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    if db_project.status != "submitted": raise HTTPException(status_code=400, detail="專案不是在『已提交』狀態")
    
    db_project.status = "completed"
    db.commit()
    db.refresh(db_project)
    return db_project

@app.post("/projects/{project_id}/reject", response_model=ProjectInDB)
def reject_project(project_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_client_user)):
    db_project = db.query(Project).filter(Project.id == project_id).first()
    if not db_project: raise HTTPException(status_code=404, detail="專案不存在")
    if db_project.owner_id != current_user.id: raise HTTPException(status_code=403, detail="權限不足")
    if db_project.status != "submitted": raise HTTPException(status_code=400, detail="專案不是在『已提交』狀態")
    
    db_project.status = "in_progress"
    db.commit()
    db.refresh(db_project)
    return db_project

if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)