"""
Habit Tracker — Python/FastAPI + PostgreSQL/SQLite
Run:  uvicorn main:app --reload --port 3000
"""

import os
import re
import time
import uuid
import bcrypt
import jwt as pyjwt
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, Text, create_engine, func, text
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker

load_dotenv()

# ── Config ────────────────────────────────────────────────────────────────────

DATABASE_URL    = os.getenv("DATABASE_URL", "sqlite:///./habits.db")
JWT_SECRET      = os.getenv("JWT_SECRET", "")
JWT_ALGORITHM   = "HS256"
JWT_EXPIRE_DAYS = int(os.getenv("JWT_EXPIRE_DAYS", "30"))
PORT            = int(os.getenv("PORT", "3000"))
PUBLIC_DIR      = Path(__file__).parent / "public"
DEBUG           = os.getenv("DEBUG", "false").lower() == "true"

# Если JWT_SECRET не задан в .env — генерируем случайный (токены сбросятся при перезапуске)
if not JWT_SECRET:
    import secrets
    JWT_SECRET = secrets.token_hex(32)
    print("⚠  JWT_SECRET не задан в .env — сгенерирован случайный (токены сбросятся при перезапуске)")

# ── Database ──────────────────────────────────────────────────────────────────

_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine        = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal  = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id            = Column(String, primary_key=True)
    username      = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    created_at    = Column(String, nullable=False)
    avatar        = Column(Text, nullable=True)
    token_version = Column(Integer, nullable=False, default=0)  # инвалидируется при смене пароля

    habits = relationship("Habit", back_populates="user", cascade="all, delete-orphan")


class Habit(Base):
    __tablename__ = "habits"

    id          = Column(String, primary_key=True)
    user_id     = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name        = Column(String, nullable=False)
    description = Column(Text, nullable=False, default="")
    icon        = Column(String, nullable=False, default="sun")
    color       = Column(String, nullable=False, default="#39d353")
    goal        = Column(Integer, nullable=False, default=1)
    archived    = Column(Boolean, nullable=False, default=False)
    created_at  = Column(String, nullable=False)
    sort_order  = Column(Integer, nullable=False, default=0)
    deadline    = Column(String, nullable=True)
    start_date  = Column(String, nullable=True)

    user        = relationship("User", back_populates="habits")
    completions = relationship("Completion", back_populates="habit", cascade="all, delete-orphan")


class Completion(Base):
    __tablename__ = "completions"

    habit_id = Column(String, ForeignKey("habits.id", ondelete="CASCADE"), primary_key=True)
    date     = Column(String, primary_key=True)
    count    = Column(Integer, nullable=False, default=1)

    habit = relationship("Habit", back_populates="completions")


Base.metadata.create_all(bind=engine)

# Migrations for existing databases
with engine.connect() as _conn:
    for _sql in [
        "ALTER TABLE users ADD COLUMN avatar TEXT",
        "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE habits ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE habits ADD COLUMN deadline TEXT",
        "ALTER TABLE habits ADD COLUMN start_date TEXT",
    ]:
        try:
            _conn.execute(text(_sql))
            _conn.commit()
        except Exception:
            pass

# ── Auth utilities ────────────────────────────────────────────────────────────

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

# Заранее вычисленный хеш: bcrypt выполняется всегда (даже если пользователь не найден) → защита от timing attack
_DUMMY_HASH: str = bcrypt.hashpw(b"dummy-timing-protection", bcrypt.gensalt()).decode()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def create_token(user_id: str, username: str, token_version: int) -> str:
    expire = datetime.now(timezone.utc) + timedelta(days=JWT_EXPIRE_DAYS)
    return pyjwt.encode(
        {"sub": user_id, "username": username, "tv": token_version, "exp": expire},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def uid() -> str:
    return uuid.uuid4().hex[:12]


def today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


# Rate limiting — скользящее окно в памяти, без внешних зависимостей
_rate_buckets:    dict  = defaultdict(list)
_rate_last_clean: float = 0.0

def _cleanup_rate_buckets() -> None:
    """Периодически удаляем устаревшие записи, чтобы не росла память."""
    global _rate_last_clean
    now = time.monotonic()
    if now - _rate_last_clean < 300:   # чистим не чаще раза в 5 минут
        return
    _rate_last_clean = now
    stale = [k for k, v in _rate_buckets.items() if not v or (now - max(v)) > 120]
    for k in stale:
        del _rate_buckets[k]

def get_client_ip(request: Request) -> str:
    """Корректный IP за прокси/ngrok через заголовок X-Forwarded-For."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def rate_limit(ip: str, key: str, limit: int = 10, window: int = 60) -> None:
    _cleanup_rate_buckets()
    bucket_key = f"{key}:{ip}"
    now        = time.monotonic()
    bucket     = [t for t in _rate_buckets[bucket_key] if now - t < window]
    _rate_buckets[bucket_key] = bucket
    if len(bucket) >= limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Слишком много попыток. Подождите {window} секунд."
        )
    _rate_buckets[bucket_key].append(now)

# ── Dependencies ──────────────────────────────────────────────────────────────

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Не авторизован")
    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("sub")
        tv      = payload.get("tv")
        if not user_id:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Недействительный токен")
    except pyjwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Срок действия токена истёк")
    except pyjwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Токен недействителен")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Пользователь не найден")

    # Проверяем версию токена — инвалидируется при смене пароля
    if tv != user.token_version:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Токен отозван. Войдите заново.")

    return user

# ── Pydantic schemas ──────────────────────────────────────────────────────────

class RegisterBody(BaseModel):
    username: str = Field(..., min_length=2, max_length=40)
    password: str = Field(..., min_length=8, max_length=128)


class LoginBody(BaseModel):
    username: str = Field(..., max_length=40)
    password: str = Field(..., max_length=128)


class HabitCreateBody(BaseModel):
    name:     str            = Field(..., min_length=1, max_length=200)
    desc:     Optional[str]  = Field("",  max_length=2000)
    icon:     Optional[str]  = Field("sun",     max_length=20)
    color:    Optional[str]  = Field("#39d353", max_length=20)
    goal:     Optional[int]  = Field(1, ge=1, le=50)
    created:  Optional[str]  = Field(None, max_length=10)
    deadline:   Optional[str]  = Field(None, max_length=10)
    start_date: Optional[str]  = Field(None, max_length=10)


class HabitUpdateBody(BaseModel):
    name:       str            = Field(..., min_length=1, max_length=200)
    desc:       Optional[str]  = Field("",  max_length=2000)
    icon:       Optional[str]  = Field("sun",     max_length=20)
    color:      Optional[str]  = Field("#39d353", max_length=20)
    goal:       Optional[int]  = Field(1, ge=1, le=50)
    archived:   Optional[bool] = False
    deadline:   Optional[str]  = Field(None, max_length=10)
    start_date: Optional[str]  = Field(None, max_length=10)


class CompletionsBody(BaseModel):
    completions: Dict[str, int] = Field(..., max_length=400)


class HabitsOrderBody(BaseModel):
    ids: list[str] = Field(..., max_length=500)


class ProfileUpdateBody(BaseModel):
    username: Optional[str] = Field(None, min_length=2, max_length=40)
    avatar:   Optional[str] = None


class PasswordChangeBody(BaseModel):
    old_password:     str = Field(..., max_length=128)
    new_password:     str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., max_length=128)

# ── Validators ────────────────────────────────────────────────────────────────

_DATE_RE   = re.compile(r'^\d{4}-\d{2}-\d{2}$')
_COLOR_RE  = re.compile(r'^#[0-9a-fA-F]{6}$')
_ICONS_OK  = {"sun", "bolt", "book"}
_MAX_AVATAR_B64  = 4 * 1024 * 1024  # base64 3 MB image ≈ 4 MB string
# SVG исключён — может содержать встроенный JavaScript
_ALLOWED_IMG_MIME = {"data:image/jpeg", "data:image/jpg", "data:image/png",
                     "data:image/gif",  "data:image/webp"}

def validate_completions(comps: Dict[str, int]) -> None:
    for date, count in comps.items():
        if not _DATE_RE.match(date):
            raise HTTPException(400, f"Недопустимый формат даты: {date}")
        if count < 1 or count > 50:   # max = максимальная цель (goal le=50)
            raise HTTPException(400, f"Недопустимое значение count для {date}")

def validate_avatar(avatar: str) -> None:
    if len(avatar) > _MAX_AVATAR_B64:
        raise HTTPException(413, "Аватар слишком большой. Максимум 3 МБ.")
    # Извлекаем MIME-тип из data URL: "data:image/png;base64,..." → "data:image/png"
    mime = avatar.split(";")[0] if avatar.startswith("data:") else ""
    if mime not in _ALLOWED_IMG_MIME:
        raise HTTPException(400, "Допустимые форматы: JPEG, PNG, GIF, WebP.")

# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="Habit Tracker",
    docs_url="/api/docs" if DEBUG else None,
    redoc_url=None,
)

# Лимит размера тела запроса: 6 МБ (аватар до 4 МБ + запас для JSON)
_MAX_BODY = 6 * 1024 * 1024

@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    if request.headers.get("content-length"):
        if int(request.headers["content-length"]) > _MAX_BODY:
            raise HTTPException(413, "Тело запроса слишком большое. Максимум 6 МБ.")
    return await call_next(request)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    # Скрываем версию сервера
    response.headers["Server"]                    = "webserver"
    # Запрет кликджекинга
    response.headers["X-Frame-Options"]           = "DENY"
    # Браузер не угадывает MIME-тип
    response.headers["X-Content-Type-Options"]    = "nosniff"
    # Встроенная XSS-защита браузера
    response.headers["X-XSS-Protection"]          = "1; mode=block"
    # Не отправляем Referer на другие домены
    response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
    # Запрет доступа к геолокации/камере/микрофону
    response.headers["Permissions-Policy"]        = "geolocation=(), camera=(), microphone=()"
    # CSP: разрешаем только собственные ресурсы + data: для аватаров
    response.headers["Content-Security-Policy"]   = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "   # inline-скрипты нужны (всё в одном HTML-файле)
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "                # data: нужен для base64-аватаров
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    return response

# ── Auth routes ───────────────────────────────────────────────────────────────

@app.post("/api/auth/register")
def register(request: Request, body: RegisterBody, db: Session = Depends(get_db)):
    rate_limit(get_client_ip(request), "register", limit=5, window=60)

    name = body.username.strip()
    if not re.match(r'^[a-zA-Zа-яА-ЯёЁ0-9_.\-]+$', name):
        raise HTTPException(400, "Имя содержит недопустимые символы")

    if db.query(User).filter(User.username.ilike(name)).first():
        raise HTTPException(409, "Пользователь с таким именем уже существует")

    user = User(
        id=uid(),
        username=name,
        password_hash=hash_password(body.password),
        created_at=today(),
        token_version=0,
    )
    db.add(user)
    db.commit()

    return {
        "token": create_token(user.id, user.username, user.token_version),
        "user":  {"id": user.id, "username": user.username},
    }


@app.post("/api/auth/login")
def login(request: Request, body: LoginBody, db: Session = Depends(get_db)):
    rate_limit(get_client_ip(request), "login", limit=10, window=60)

    user = db.query(User).filter(User.username.ilike(body.username.strip())).first()

    # Всегда выполняем bcrypt, чтобы устранить timing attack
    candidate_hash = user.password_hash if user else _DUMMY_HASH
    password_ok    = verify_password(body.password, candidate_hash)

    if not user or not password_ok:
        raise HTTPException(401, "Неверное имя пользователя или пароль")

    return {
        "token": create_token(user.id, user.username, user.token_version),
        "user":  {"id": user.id, "username": user.username},
    }

# ── Profile routes ────────────────────────────────────────────────────────────

@app.get("/api/auth/me")
def get_me(current_user: User = Depends(get_current_user)):
    return {
        "id":       current_user.id,
        "username": current_user.username,
        "avatar":   current_user.avatar,
    }


@app.put("/api/auth/profile")
def update_profile(
    body:         ProfileUpdateBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    if body.username is not None:
        name = body.username.strip()
        if not re.match(r'^[a-zA-Zа-яА-ЯёЁ0-9_.\-]+$', name):
            raise HTTPException(400, "Имя содержит недопустимые символы")
        taken = db.query(User).filter(
            User.username.ilike(name), User.id != current_user.id
        ).first()
        if taken:
            raise HTTPException(409, "Это имя уже занято другим пользователем")
        current_user.username = name

    if body.avatar is not None:
        if body.avatar:
            validate_avatar(body.avatar)
        current_user.avatar = body.avatar or None

    db.commit()
    return {
        "id":       current_user.id,
        "username": current_user.username,
        "avatar":   current_user.avatar,
    }


@app.put("/api/auth/password")
def change_password(
    request:      Request,
    body:         PasswordChangeBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    rate_limit(get_client_ip(request), "password", limit=5, window=60)
    if not verify_password(body.old_password, current_user.password_hash):
        raise HTTPException(400, "Неверный текущий пароль")
    if body.new_password != body.confirm_password:
        raise HTTPException(400, "Пароли не совпадают")

    current_user.password_hash = hash_password(body.new_password)
    current_user.token_version += 1   # инвалидирует все ранее выданные токены
    db.commit()
    return {"ok": True}

# ── Habits routes ─────────────────────────────────────────────────────────────

@app.get("/api/habits")
def get_habits(
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    habits = (
        db.query(Habit)
        .filter(Habit.user_id == current_user.id)
        .order_by(Habit.sort_order, Habit.created_at)
        .all()
    )
    return [
        {
            "id":          h.id,
            "name":        h.name,
            "desc":        h.description,
            "icon":        h.icon,
            "color":       h.color,
            "goal":        h.goal,
            "archived":    h.archived,
            "created":     h.created_at,
            "completions": {c.date: c.count for c in h.completions},
            "deadline":    h.deadline,
            "start_date":  h.start_date,
        }
        for h in habits
    ]


@app.post("/api/habits")
def create_habit(
    body:         HabitCreateBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    max_order = db.query(func.max(Habit.sort_order)).filter(
        Habit.user_id == current_user.id
    ).scalar() or 0

    habit = Habit(
        id=uid(),
        user_id=current_user.id,
        sort_order=max_order + 1,
        name=body.name.strip(),
        description=body.desc or "",
        icon=body.icon if body.icon in _ICONS_OK else "sun",
        color=body.color if _COLOR_RE.match(body.color or "") else "#39d353",
        goal=body.goal or 1,
        created_at=body.created if body.created and _DATE_RE.match(body.created) else today(),
        deadline=body.deadline   if body.deadline   and _DATE_RE.match(body.deadline)   else None,
        start_date=body.start_date if body.start_date and _DATE_RE.match(body.start_date) else today(),
    )
    db.add(habit)
    db.commit()
    return {"id": habit.id}


@app.put("/api/habits/order")
def update_habits_order(
    body:         HabitsOrderBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    for i, habit_id in enumerate(body.ids):
        db.query(Habit).filter(
            Habit.id == habit_id, Habit.user_id == current_user.id
        ).update({"sort_order": i})
    db.commit()
    return {"ok": True}


@app.put("/api/habits/{habit_id}")
def update_habit(
    habit_id:     str,
    body:         HabitUpdateBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    habit = (
        db.query(Habit)
        .filter(Habit.id == habit_id, Habit.user_id == current_user.id)
        .first()
    )
    if not habit:
        raise HTTPException(404, "Привычка не найдена")

    habit.name        = body.name.strip()
    habit.description = body.desc or ""
    habit.icon        = body.icon if body.icon in _ICONS_OK else "sun"
    habit.color       = body.color if _COLOR_RE.match(body.color or "") else "#39d353"
    habit.goal        = body.goal or 1
    habit.archived    = body.archived   if body.archived is not None else False
    habit.deadline    = body.deadline   if body.deadline   and _DATE_RE.match(body.deadline)   else None
    habit.start_date  = body.start_date if body.start_date and _DATE_RE.match(body.start_date) else habit.start_date
    db.commit()
    return {"ok": True}


@app.delete("/api/habits/{habit_id}")
def delete_habit(
    habit_id:     str,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    habit = (
        db.query(Habit)
        .filter(Habit.id == habit_id, Habit.user_id == current_user.id)
        .first()
    )
    if not habit:
        raise HTTPException(404, "Привычка не найдена")

    db.delete(habit)
    db.commit()
    return {"ok": True}


@app.put("/api/habits/{habit_id}/completions")
def update_completions(
    habit_id:     str,
    body:         CompletionsBody,
    current_user: User    = Depends(get_current_user),
    db:           Session = Depends(get_db),
):
    habit = (
        db.query(Habit)
        .filter(Habit.id == habit_id, Habit.user_id == current_user.id)
        .first()
    )
    if not habit:
        raise HTTPException(404, "Привычка не найдена")

    validate_completions(body.completions)

    db.query(Completion).filter(Completion.habit_id == habit_id).delete()
    for date, count in body.completions.items():
        if count > 0:
            db.add(Completion(habit_id=habit_id, date=date, count=count))
    db.commit()
    return {"ok": True}

# ── Serve frontend (must be last) ─────────────────────────────────────────────

@app.get("/{full_path:path}", include_in_schema=False)
def serve_frontend(full_path: str):
    public = PUBLIC_DIR.resolve()
    asset  = (PUBLIC_DIR / full_path).resolve()

    # Защита от path traversal: файл должен лежать внутри public/
    if asset.is_file() and asset.is_relative_to(public):
        return FileResponse(asset)

    return FileResponse(PUBLIC_DIR / "index.html")
