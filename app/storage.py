import boto3
from botocore.exceptions import ClientError
from fastapi import HTTPException, status

from app.config import settings


def get_s3_client():
    return boto3.client(
        "s3",
        region_name=settings.AWS_REGION,
        aws_access_key_id=settings.S3_ACCESS_KEY,
        aws_secret_access_key=settings.S3_SECRET_KEY,
        endpoint_url=settings.S3_ENDPOINT or None,
    )


def upload_pii_document(file_bytes: bytes, object_key: str, content_type: str) -> dict:
    """Uploads an encrypted object to S3 (exercises s3:PutObject)."""
    s3 = get_s3_client()
    try:
        response = s3.put_object(
            Bucket=settings.S3_BUCKET,
            Key=object_key,
            Body=file_bytes,
            ContentType=content_type or "application/octet-stream",
            ServerSideEncryption="AES256",
        )
        return {
            "bucket": settings.S3_BUCKET,
            "object_key": object_key,
            "etag": response.get("ETag", "").strip('"'),
            "encryption": response.get("ServerSideEncryption", "AES256"),
        }
    except ClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"AWS S3 upload error: {exc.response['Error']['Message']}",
        )


def list_vault_documents(prefix: str = "") -> list[dict]:
    """Lists objects in the vault bucket (exercises s3:ListBucket)."""
    s3 = get_s3_client()
    try:
        response = s3.list_objects_v2(Bucket=settings.S3_BUCKET, Prefix=prefix)
        contents = response.get("Contents", [])
        return [
            {
                "object_key": item["Key"],
                "size_bytes": item["Size"],
                "last_modified": item["LastModified"].isoformat(),
            }
            for item in contents
        ]
    except ClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"AWS S3 list error: {exc.response['Error']['Message']}",
        )


def generate_secure_download_url(object_key: str, expires_in: int = 300) -> str:
    """Creates a temporary 5-minute presigned URL (exercises s3:GetObject)."""
    s3 = get_s3_client()
    try:
        return s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": settings.S3_BUCKET, "Key": object_key},
            ExpiresIn=expires_in,
        )
    except ClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"AWS S3 presign error: {exc.response['Error']['Message']}",
        )