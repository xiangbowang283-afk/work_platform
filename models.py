# models.py
from sqlalchemy import Column, Integer, String, Float, ForeignKey, Enum
from sqlalchemy.orm import relationship
from database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(Enum("client", "freelancer", name="user_roles"), nullable=False)
    
    # 延伸需求 3 (同學 C) 預留欄位：自我介紹、頭像路徑
    intro = Column(String, nullable=True)
    avatar_url = Column(String, nullable=True)

    projects_owned = relationship("Project", foreign_keys="[Project.owner_id]", back_populates="owner")
    bids = relationship("Bid", back_populates="freelancer")
    projects_assigned = relationship("Project", foreign_keys="[Project.selected_freelancer_id]", back_populates="selected_freelancer")

class Project(Base):
    __tablename__ = "projects"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True, nullable=False)
    description = Column(String)
    status = Column(String, default="open", nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    selected_freelancer_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    submission_file_url = Column(String, nullable=True)
    
    # 延伸需求 2 (同學 B) 預留欄位：評分 (1-5)
    rating = Column(Integer, nullable=True)

    owner = relationship("User", foreign_keys=[owner_id], back_populates="projects_owned")
    selected_freelancer = relationship("User", foreign_keys=[selected_freelancer_id], back_populates="projects_assigned")
    bids = relationship("Bid", back_populates="project", cascade="all, delete-orphan")

class Bid(Base):
    __tablename__ = "bids"
    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    freelancer_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    amount = Column(Float, nullable=False)
    message = Column(String, nullable=True)
    
    project = relationship("Project", back_populates="bids")
    freelancer = relationship("User", back_populates="bids")