# schemas.py
from pydantic import BaseModel, ConfigDict
from typing import Optional

class UserBase(BaseModel):
    username: str

class UserCreate(UserBase):
    password: str
    role: str 

class UserInDB(UserBase):
    id: int
    role: str
    # 延伸 3
    intro: Optional[str] = None
    avatar_url: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class ProjectBase(BaseModel):
    title: str
    description: Optional[str] = None

class ProjectCreate(ProjectBase):
    pass

class ProjectUpdate(ProjectBase):
    pass

class ProjectInDB(ProjectBase):
    id: int
    status: str
    owner_id: int
    selected_freelancer_id: Optional[int] = None
    submission_file_url: Optional[str] = None
    rating: Optional[int] = None # 延伸 2
    model_config = ConfigDict(from_attributes=True)

class BidBase(BaseModel):
    amount: float
    message: Optional[str] = None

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

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None