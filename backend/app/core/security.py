"""鉴权与安全模块"""
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from threading import Lock
from jose import JWTError, jwt
from passlib.context import CryptContext
from app.core.config import get_settings

settings = get_settings()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    """创建 JWT 访问令牌"""
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.secret_key, algorithm=ALGORITHM)


def verify_token(token: str) -> dict | None:
    """验证 JWT 令牌"""
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        return None


def hash_password(password: str) -> str:
    """密码哈希"""
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """验证密码"""
    return pwd_context.verify(plain, hashed)


def sanitize_filename(name: str) -> str:
    """安全化文件名（防止路径穿越）"""
    import re
    return re.sub(r"[^\w\-.]", "_", name.strip())


def validate_crash_id(crash_id: str) -> bool:
    """验证崩溃 ID 格式（防注入）"""
    return bool(re.match(r"^[a-f0-9]{8,64}$", crash_id))


_TENANT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def is_valid_tenant_id(tenant_id: str) -> bool:
    """验证租户 ID 格式"""
    return bool(_TENANT_RE.fullmatch(tenant_id or ""))


class RateLimiter:
    """进程内滑动窗口限流器（单实例部署基线）"""

    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        if limit <= 0:
            return True
        now = time.time()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True

    def reset(self):
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()
