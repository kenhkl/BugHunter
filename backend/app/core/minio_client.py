"""MinIO 客户端管理"""
from minio import Minio
from app.core.config import get_settings

settings = get_settings()

minio_client = Minio(
    endpoint=settings.minio_endpoint,
    access_key=settings.minio_access_key,
    secret_key=settings.minio_secret_key,
    secure=settings.minio_secure,
)


def ensure_bucket():
    """确保存储桶存在"""
    bucket_name = settings.minio_bucket
    found = minio_client.bucket_exists(bucket_name)
    if not found:
        minio_client.make_bucket(bucket_name)
    return bucket_name
