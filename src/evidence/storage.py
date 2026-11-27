import logging
from supabase import ClientOptions, create_client

from src.core.config import settings

logger = logging.getLogger(__name__)

# Active web content types (e.g., text/html, image/svg+xml) are intentionally
# excluded so they cannot execute scripts inline in the application's origin.
PREVIEWABLE_MIME_TYPES = {
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/bmp",
    "application/pdf",
    "text/plain",
    "text/csv",
    "application/json",
    "text/markdown",
    "video/mp4",
    "video/webm",
    "video/ogg",
}


class StorageError(Exception):
    """Base exception for evidence storage operations."""


class StorageConfigurationError(StorageError):
    """Raised when required storage credentials or configuration are missing."""


class StorageConflictError(StorageError):
    """Raised when attempting to overwrite an existing evidence object."""


class StorageFileNotFoundError(StorageError):
    """Raised when an evidence object does not exist in storage."""


class StorageUnavailableError(StorageError):
    """Raised when the storage backend is unreachable or returns an unexpected error."""


def _is_not_found_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "404" in msg
        or "not found" in msg
        or "not_found" in msg
        or "no such" in msg
    )


def _is_conflict_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "409" in msg
        or "already exists" in msg
        or "duplicate" in msg
    )


class StorageService:
    def __init__(self):
        self.bucket = settings.supabase_storage_bucket
        self.archive_bucket = settings.supabase_archive_bucket
        self._supabase_client = None

    def get_client(self):
        if self._supabase_client is None:
            if not settings.supabase_service_role_key:
                raise StorageConfigurationError(
                    "SUPABASE_SERVICE_ROLE_KEY is required for private evidence storage operations."
                )
            self._supabase_client = create_client(
                settings.supabase_url,
                settings.supabase_service_role_key,
                options=ClientOptions(
                    auto_refresh_token=False,
                    persist_session=False,
                ),
            )
        return self._supabase_client

    def upload_file(
        self,
        storage_path: str,
        file_bytes: bytes,
        mime_type: str | None = None,
        *,
        bucket_name: str | None = None,
    ) -> str:
        """
        Uploads file bytes to a private Supabase Storage bucket without overwriting
        existing objects (x-upsert=false). Raises on any failure.
        """
        target_bucket = bucket_name or self.bucket
        client = self.get_client()
        content_type = mime_type or "application/octet-stream"
        try:
            client.storage.from_(target_bucket).upload(
                path=storage_path,
                file=file_bytes,
                file_options={"content-type": content_type, "x-upsert": "false"},
            )
            return storage_path
        except StorageError:
            raise
        except Exception as exc:
            if _is_conflict_error(exc):
                raise StorageConflictError(
                    f"Evidence object already exists at '{storage_path}' in '{target_bucket}' and cannot be overwritten."
                ) from exc
            raise StorageUnavailableError(
                f"Failed to upload evidence file to storage ({target_bucket}): {exc}"
            ) from exc

    def download_file(
        self,
        storage_path: str,
        *,
        bucket_name: str | None = None,
    ) -> bytes:
        """
        Downloads actual file bytes from a private Supabase Storage bucket.
        Raises StorageFileNotFoundError if missing, or StorageUnavailableError on failure.
        """
        target_bucket = bucket_name or self.bucket
        client = self.get_client()
        try:
            data = client.storage.from_(target_bucket).download(storage_path)
            if data is None:
                raise StorageFileNotFoundError(
                    f"Evidence file not found in storage ({target_bucket}) at '{storage_path}'."
                )
            return data
        except StorageError:
            raise
        except Exception as exc:
            if _is_not_found_error(exc):
                raise StorageFileNotFoundError(
                    f"Evidence file not found in storage ({target_bucket}) at '{storage_path}'."
                ) from exc
            raise StorageUnavailableError(
                f"Failed to retrieve evidence file from storage ({target_bucket}): {exc}"
            ) from exc

    def delete_file(
        self,
        storage_path: str,
        *,
        bucket_name: str | None = None,
    ) -> None:
        """
        Removes an unregistered object from Supabase Storage.
        Intended strictly for compensating cleanup when registration or recovery
        commits fail; never exposed for registered evidence or archive objects.
        """
        target_bucket = bucket_name or self.bucket
        client = self.get_client()
        try:
            client.storage.from_(target_bucket).remove([storage_path])
        except Exception as exc:
            logger.warning(
                "Failed to clean up orphaned storage object '%s' in '%s': %s",
                storage_path,
                target_bucket,
                exc,
            )
            raise StorageUnavailableError(
                f"Failed to remove orphaned storage object '{storage_path}': {exc}"
            ) from exc

    @staticmethod
    def is_previewable(mime_type: str | None) -> bool:
        if not mime_type:
            return False
        base_mime = mime_type.split(";")[0].strip().lower()
        return base_mime in PREVIEWABLE_MIME_TYPES


storage_service = StorageService()
