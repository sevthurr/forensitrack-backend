
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = BASE_DIR / ".env"


class Settings(BaseSettings):
    app_name: str = "ForensiTrack API"
    app_env: str = "development"

    database_url: str
    supabase_url: str
    supabase_publishable_key: str
    supabase_service_role_key: str | None = None
    supabase_storage_bucket: str = "evidence"
    supabase_archive_bucket: str = "evidence-archive"

    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000"
    frontend_url: str = "http://localhost:5173"
    invite_redirect_url: str | None = None
    max_upload_size_bytes: int = 52428800  # 50 MB

    def get_cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def validate_production_settings(self) -> None:
        origins = self.get_cors_origins_list()
        if "*" in origins:
            raise ValueError(
                "CORS_ORIGINS cannot contain wildcard '*' when credentialed requests are enabled."
            )
        if self.app_env.strip().lower() == "production" and not origins:
            raise ValueError(
                "CORS_ORIGINS must specify at least one explicit frontend origin in production."
            )

    def get_invite_redirect_url(self) -> str:
        is_prod = self.app_env.strip().lower() == "production"
        if self.invite_redirect_url and self.invite_redirect_url.strip():
            explicit = self.invite_redirect_url.strip()
            if not (is_prod and explicit.startswith(("http://localhost", "http://127.0.0.1"))):
                return explicit

        base_url = self.frontend_url.strip().rstrip("/")
        if is_prod and base_url in {
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        }:
            for origin in self.get_cors_origins_list():
                normalized = origin.rstrip("/")
                if not normalized.startswith(("http://localhost", "http://127.0.0.1")):
                    base_url = normalized
                    break

        # Return the origin root without a '#' hash fragment. Supabase's email
        # ConfirmationURL embeds redirect_to in the query string, where an
        # unencoded '#' is stripped by browsers before reaching /auth/v1/verify.
        # The frontend Layout intercepts #access_token= / #error= at root and
        # renders AcceptInvite directly.
        return f"{base_url}/"

    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()

