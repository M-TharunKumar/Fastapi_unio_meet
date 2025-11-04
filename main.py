from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional, List
from passlib.context import CryptContext
from jose import jwt, JWTError
import datetime
import uuid
import requests
import time

# ============================================================== #
# CONFIGURATION
# ============================================================== #
SECRET_KEY = "12345"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
REFRESH_TOKEN_EXPIRE_DAYS = 7

GOOGLE_TOKEN_INFO_URL = "https://oauth2.googleapis.com/tokeninfo"
MICROSOFT_GRAPH_ME_URL = "https://graph.microsoft.com/v1.0/me"

# ============================================================== #
# APP & SECURITY
# ============================================================== #
app = FastAPI(title="Google & Microsoft Auth API", version="3.0.0")
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ============================================================== #
# HELPERS
# ============================================================== #
def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: int = None):
    to_encode = data.copy()
    expire = datetime.datetime.utcnow() + datetime.timedelta(
        minutes=expires_delta or ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def create_refresh_token(data: dict, expires_delta: int = None):
    to_encode = data.copy()
    expire = datetime.datetime.utcnow() + datetime.timedelta(
        days=expires_delta or REFRESH_TOKEN_EXPIRE_DAYS
    )
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Invalid token type")
        username: str = payload.get("sub")
        if username is None or username not in fake_users_db:
            raise HTTPException(status_code=401, detail="Invalid authentication")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ============================================================== #
# DATABASE SIMULATION
# ============================================================== #
fake_users_db = {}
fake_refresh_tokens = {}
meetings_db = {}
chat_db = {}
notifications_db = {}

# ============================================================== #
# MODELS
# ============================================================== #
class User(BaseModel):
    username: str
    password: str
    email: Optional[str] = None

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str

class RefreshTokenRequest(BaseModel):
    refresh_token: str

class GoogleAuthRequest(BaseModel):
    id_token: str

class MicrosoftAuthRequest(BaseModel):
    access_token: str
    provider: str  # must be "microsoft"

class Meeting(BaseModel):
    meeting_id: str
    meeting_link: str

class JoinMeetingRequest(BaseModel):
    meeting_link: str

class UserProfile(BaseModel):
    username: str
    email: Optional[str] = None

class UpdateProfileRequest(BaseModel):
    username: Optional[str] = None
    password: Optional[str] = None
    email: Optional[str] = None

class Notification(BaseModel):
    id: str
    recipient: str
    message: str
    timestamp: str

class SendNotificationRequest(BaseModel):
    recipient: str
    message: str

# ============================================================== #
# AUTH ROUTES
# ============================================================== #
@app.post("/auth/signup")
def signup(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=400, detail="User already exists")
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hash_password(user.password),
        "email": user.email
    }
    return {"msg": "User created successfully"}

@app.post("/auth/login", response_model=Token)
def login(user: User):
    user_dict = fake_users_db.get(user.username)
    if not user_dict or not verify_password(user.password, user_dict["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access_token = create_access_token({"sub": user.username})
    refresh_token = create_refresh_token({"sub": user.username})
    fake_refresh_tokens[user.username] = refresh_token
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@app.post("/auth/logout")
def logout_user(current_user: str = Depends(get_current_user)):
    if current_user in fake_refresh_tokens:
        del fake_refresh_tokens[current_user]
    return {"msg": f"User '{current_user}' logged out successfully."}

@app.post("/auth/refresh", response_model=Token)
def refresh_token(request: RefreshTokenRequest):
    try:
        payload = jwt.decode(request.refresh_token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Invalid token type")
        username: str = payload.get("sub")
        if username is None or username not in fake_users_db:
            raise HTTPException(status_code=401, detail="Invalid authentication")
        if fake_refresh_tokens.get(username) != request.refresh_token:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
        new_access_token = create_access_token({"sub": username})
        new_refresh_token = create_refresh_token({"sub": username})
        fake_refresh_tokens[username] = new_refresh_token
        return {"access_token": new_access_token, "refresh_token": new_refresh_token, "token_type": "bearer"}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ✅ GOOGLE LOGIN
@app.post("/auth/google", response_model=Token)
def google_login(request: GoogleAuthRequest):
    try:
        response = requests.get(GOOGLE_TOKEN_INFO_URL, params={"id_token": request.id_token})
        if response.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid Google ID token")

        data = response.json()
        email = data.get("email")
        name = data.get("name") or email.split("@")[0]

        if not email:
            raise HTTPException(status_code=400, detail="Email not found in token")

        if name not in fake_users_db:
            fake_users_db[name] = {
                "username": name,
                "hashed_password": hash_password(str(uuid.uuid4())),
                "email": email
            }

        access_token = create_access_token({"sub": name})
        refresh_token = create_refresh_token({"sub": name})
        fake_refresh_tokens[name] = refresh_token

        return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# ✅ MICROSOFT LOGIN
@app.post("/auth/microsoft", response_model=Token)
def microsoft_login(request: MicrosoftAuthRequest):
    if request.provider.lower() != "microsoft":
        raise HTTPException(status_code=400, detail="Invalid provider")
    try:
        headers = {"Authorization": f"Bearer {request.access_token}"}
        response = requests.get(MICROSOFT_GRAPH_ME_URL, headers=headers)

        if response.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid Microsoft access token")

        ms_user = response.json()
        email = ms_user.get("mail") or ms_user.get("userPrincipalName")
        name = ms_user.get("displayName") or email.split("@")[0]

        if not email:
            raise HTTPException(status_code=400, detail="Email not found in token")

        if name not in fake_users_db:
            fake_users_db[name] = {
                "username": name,
                "hashed_password": hash_password(str(uuid.uuid4())),
                "email": email
            }

        access_token = create_access_token({"sub": name})
        refresh_token = create_refresh_token({"sub": name})
        fake_refresh_tokens[name] = refresh_token

        return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Microsoft login failed: {str(e)}")

# ============================================================== #
# MEETING ROUTES
# ============================================================== #
@app.post("/meeting", response_model=Meeting)
def create_meeting(current_user: str = Depends(get_current_user)):
    meeting_id = str(uuid.uuid4())[:8]
    meeting_link = f"http://localhost:8000/meet/{meeting_id}"
    meetings_db[meeting_id] = {"host": current_user, "participants": [current_user], "meeting_link": meeting_link}
    chat_db[meeting_id] = []
    return {"meeting_id": meeting_id, "meeting_link": meeting_link}

@app.post("/join_meeting")
def join_meeting(request: JoinMeetingRequest, current_user: str = Depends(get_current_user)):
    meeting = next((m for m in meetings_db.values() if m["meeting_link"] == request.meeting_link), None)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in meeting["participants"]:
        meeting["participants"].append(current_user)
    return {"msg": f"{current_user} joined {request.meeting_link}"}

@app.get("/meetings/{meeting_id}")
def get_meeting_details(meeting_id: str, current_user: str = Depends(get_current_user)):
    meeting = meetings_db.get(meeting_id)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")
    return {
        "meeting_id": meeting_id,
        "host": meeting["host"],
        "participants": meeting["participants"],
        "meeting_link": meeting["meeting_link"],
        "chat_messages": chat_db.get(meeting_id, [])
    }

# ============================================================== #
# USER PROFILE & NOTIFICATIONS
# ============================================================== #
@app.get("/users", response_model=List[UserProfile])
def list_users(search: Optional[str] = Query(None), current_user: str = Depends(get_current_user)):
    users = []
    for user in fake_users_db.values():
        if search:
            if search.lower() in user["username"].lower() or (user["email"] and search.lower() in user["email"].lower()):
                users.append({"username": user["username"], "email": user.get("email")})
        else:
            users.append({"username": user["username"], "email": user.get("email")})
    return users

@app.get("/Users", response_model=UserProfile)
def get_profile(current_user: str = Depends(get_current_user)):
    user = fake_users_db.get(current_user)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {"username": user["username"], "email": user.get("email")}

@app.put("/Users", response_model=UserProfile)
def update_profile(request: UpdateProfileRequest, current_user: str = Depends(get_current_user)):
    user = fake_users_db.get(current_user)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if request.username:
        if request.username != current_user and request.username in fake_users_db:
            raise HTTPException(status_code=400, detail="Username already exists")
        user["username"] = request.username
        fake_users_db[request.username] = fake_users_db.pop(current_user)
        if current_user in fake_refresh_tokens:
            fake_refresh_tokens[request.username] = fake_refresh_tokens.pop(current_user)
        current_user = request.username
    if request.password:
        user["hashed_password"] = hash_password(request.password)
    if request.email:
        user["email"] = request.email
    return {"username": user["username"], "email": user.get("email")}

@app.delete("/Users")
def delete_profile(current_user: str = Depends(get_current_user)):
    user = fake_users_db.pop(current_user, None)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    fake_refresh_tokens.pop(current_user, None)
    for meeting in meetings_db.values():
        if current_user in meeting["participants"]:
            meeting["participants"].remove(current_user)
    return {"msg": f"User '{current_user}' deleted successfully"}

@app.post("/notifications/send")
def send_notification(request: SendNotificationRequest, current_user: str = Depends(get_current_user)):
    recipient = request.recipient
    if recipient not in fake_users_db:
        raise HTTPException(status_code=404, detail="Recipient not found")
    notification_id = str(uuid.uuid4())
    timestamp = datetime.datetime.utcnow().isoformat()
    notification = {"id": notification_id, "recipient": recipient, "message": request.message, "timestamp": timestamp}
    notifications_db.setdefault(recipient, []).append(notification)
    return {"msg": f"Notification sent to {recipient}", "notification": notification}

@app.get("/notifications", response_model=List[Notification])
def get_notifications(current_user: str = Depends(get_current_user)):
    return notifications_db.get(current_user, [])

@app.get("/health")
def health_check():
    start = time.time()
    return {"status": "ok", "uptime": f"{round(time.time() - start, 3)}s", "message": "Server running smoothly"}
