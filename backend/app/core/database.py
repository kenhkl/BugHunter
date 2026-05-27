"""数据库会话与引擎管理"""
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from app.core.config import get_settings

settings = get_settings()

engine = create_async_engine(
    settings.database_url,
    echo=settings.debug,
    pool_size=20,
    max_overflow=10,
    pool_pre_ping=True,
)

async_session = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncSession:
    async with async_session() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db():
    """创建所有数据库表并启用 TimescaleDB hypertable"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        # Enable TimescaleDB extension and create hypertables
        try:
            await conn.execute(
                __import__("sqlalchemy").text(
                    "CREATE EXTENSION IF NOT EXISTS timescaledb"
                )
            )
            # Convert crashes table to hypertable for time-series queries
            await conn.execute(
                __import__("sqlalchemy").text(
                    "SELECT create_hypertable('crashes', 'created_at', if_not_exists => true)"
                )
            )
        except Exception:
            # TimescaleDB not available - continue without hypertables
            pass
