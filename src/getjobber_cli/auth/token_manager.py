"""Token storage and management for GetJobber CLI."""

import json
import time
from pathlib import Path
from typing import Optional

import keyring

from getjobber_cli.auth.oauth import OAuthFlow, is_refresh_auth_failure
from getjobber_cli.constants import (
    CONFIG_DIR_NAME,
    CREDENTIALS_FILE_NAME,
    DEFAULT_TOKEN_EXPIRY,
    KEYRING_SERVICE_NAME,
    KEYRING_USERNAME,
    TOKEN_EXPIRY_BUFFER,
)
from getjobber_cli.utils.config import get_config
from getjobber_cli.utils.errors import (
    ConfigurationError,
    NotAuthenticatedError,
    OAuthError,
    TokenExpiredError,
    TokenStorageError,
)

AUTH_STATUS_AUTHENTICATED = "authenticated"
AUTH_STATUS_REFRESHABLE = "refreshable"
AUTH_STATUS_UNAUTHENTICATED = "unauthenticated"


class TokenManager:
    """Manages secure storage and retrieval of OAuth tokens."""

    def __init__(self, config_dir: Optional[Path] = None):
        """Initialize token manager.

        Args:
            config_dir: Optional custom config directory path.
                       Defaults to ~/.getjobber
        """
        if config_dir is None:
            self.config_dir = Path.home() / CONFIG_DIR_NAME
        else:
            self.config_dir = config_dir

        self.credentials_file = self.config_dir / CREDENTIALS_FILE_NAME
        self.use_keyring = self._check_keyring_available()

    def _check_keyring_available(self) -> bool:
        """Check if keyring is available and working.

        Returns:
            True if keyring is available, False otherwise.
        """
        try:
            # Try to access keyring
            keyring.get_password(KEYRING_SERVICE_NAME, "test")
            return True
        except Exception:
            return False

    def _ensure_config_dir(self) -> None:
        """Create config directory if it doesn't exist."""
        if not self.config_dir.exists():
            self.config_dir.mkdir(parents=True, exist_ok=True)
            self.config_dir.chmod(0o700)

    def store_tokens(
        self,
        access_token: str,
        refresh_token: str,
        expires_in: int = DEFAULT_TOKEN_EXPIRY,
        token_type: str = "Bearer",
    ) -> None:
        """Store tokens securely.

        Args:
            access_token: OAuth access token.
            refresh_token: OAuth refresh token.
            expires_in: Token expiry time in seconds.
            token_type: Token type (usually "Bearer").

        Raises:
            TokenStorageError: If token storage fails.
        """
        # Calculate expiry timestamp
        expiry_time = int(time.time()) + expires_in

        token_data = {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_at": expiry_time,
            "token_type": token_type,
        }

        token_json = json.dumps(token_data)

        try:
            if self.use_keyring:
                # Store in OS keychain
                keyring.set_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME, token_json)
            else:
                # Fallback to encrypted file
                self._ensure_config_dir()
                with open(self.credentials_file, "w") as f:
                    f.write(token_json)
                # Set strict permissions
                self.credentials_file.chmod(0o600)
        except Exception as e:
            raise TokenStorageError(f"Failed to store tokens: {str(e)}")

    def get_tokens(self) -> Optional[dict]:
        """Retrieve stored tokens.

        Returns:
            Dictionary with token data, or None if no tokens stored.

        Raises:
            TokenStorageError: If token retrieval fails.
        """
        try:
            if self.use_keyring:
                # Retrieve from OS keychain
                token_json = keyring.get_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME)
                if not token_json:
                    return None
            else:
                # Retrieve from file
                if not self.credentials_file.exists():
                    return None
                with open(self.credentials_file, "r") as f:
                    token_json = f.read()

            token_data = json.loads(token_json)
            return token_data

        except json.JSONDecodeError:
            raise TokenStorageError("Corrupted token data. Please login again.")
        except Exception as e:
            raise TokenStorageError(f"Failed to retrieve tokens: {str(e)}")

    def clear_tokens(self) -> None:
        """Clear stored tokens.

        Raises:
            TokenStorageError: If token clearing fails.
        """
        try:
            if self.use_keyring:
                # Clear from OS keychain
                try:
                    keyring.delete_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME)
                except keyring.errors.PasswordDeleteError:
                    # Token already cleared or doesn't exist
                    pass
            else:
                # Remove credentials file
                if self.credentials_file.exists():
                    self.credentials_file.unlink()
        except Exception as e:
            raise TokenStorageError(f"Failed to clear tokens: {str(e)}")

    def is_expired(self, token_data: dict) -> bool:
        """Check if token is expired.

        Args:
            token_data: Token data dictionary.

        Returns:
            True if token is expired or will expire soon.
        """
        expires_at = token_data.get("expires_at", 0)
        current_time = int(time.time())

        # Consider token expired if it expires within buffer time so callers
        # refresh before Jobber actually rejects the access token.
        return current_time >= (expires_at - TOKEN_EXPIRY_BUFFER)

    def is_past_expiry(self, token_data: dict) -> bool:
        """Check if the access token is past its absolute expiry (no buffer)."""
        expires_at = token_data.get("expires_at", 0)
        return int(time.time()) >= expires_at

    def get_access_token(self) -> Optional[str]:
        """Get a currently valid access token without refreshing.

        Returns:
            Access token string, or None if no valid token available.
        """
        token_data = self.get_tokens()
        if not token_data:
            return None

        if self.is_expired(token_data):
            return None

        return token_data.get("access_token")

    def get_refresh_token(self) -> Optional[str]:
        """Get refresh token.

        Returns:
            Refresh token string, or None if no token available.
        """
        token_data = self.get_tokens()
        if not token_data:
            return None

        return token_data.get("refresh_token")

    def get_expiry_time(self) -> Optional[int]:
        """Get token expiry timestamp.

        Returns:
            Expiry timestamp, or None if no token available.
        """
        token_data = self.get_tokens()
        if not token_data:
            return None

        return token_data.get("expires_at")

    def is_authenticated(self) -> bool:
        """Check if user has a currently valid (non-expired) access token.

        Does not attempt refresh. Use `ensure_access_token` or `get_auth_status`
        when expired-but-refreshable should be treated as still signed in.
        """
        token_data = self.get_tokens()
        if not token_data:
            return False

        return not self.is_expired(token_data)

    def get_auth_status(self) -> str:
        """Return authenticated / refreshable / unauthenticated.

        Uses absolute expiry (not the refresh buffer) so status stays
        "authenticated" until the access token actually expires.
        """
        token_data = self.get_tokens()
        if not token_data:
            return AUTH_STATUS_UNAUTHENTICATED

        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")
        if access_token and not self.is_past_expiry(token_data):
            return AUTH_STATUS_AUTHENTICATED
        if refresh_token:
            return AUTH_STATUS_REFRESHABLE
        return AUTH_STATUS_UNAUTHENTICATED

    def refresh_tokens(self) -> str:
        """Refresh the access token using the stored refresh token.

        Same grant_type=refresh_token POST used by `auth refresh`. Persists the
        new tokens and keeps the previous refresh token if Jobber omits one.

        Returns:
            New access token string.

        Raises:
            NotAuthenticatedError: If no tokens or no refresh token are stored.
            TokenExpiredError: If Jobber rejects the refresh token.
            ConfigurationError: If OAuth client credentials are not configured.
            OAuthError: If refresh fails for a non-auth reason (e.g. network).
        """
        token_data = self.get_tokens()
        if not token_data:
            raise NotAuthenticatedError("Not authenticated. Please login first.")

        refresh_token = token_data.get("refresh_token")
        if not refresh_token:
            raise NotAuthenticatedError("No refresh token available. Please login again.")

        return self._refresh_and_store(refresh_token)

    def ensure_access_token(self) -> str:
        """Return a valid access token, refreshing when expired or within the buffer.

        Raises:
            NotAuthenticatedError: If login is required (no usable refresh token).
            TokenExpiredError: If refresh is rejected as invalid.
            ConfigurationError: If OAuth client credentials are missing.
            OAuthError: If refresh fails due to a transient/network error.
        """
        token_data = self.get_tokens()
        if not token_data:
            raise NotAuthenticatedError()

        access_token = token_data.get("access_token")
        if access_token and not self.is_expired(token_data):
            return access_token

        refresh_token = token_data.get("refresh_token")
        if not refresh_token:
            raise NotAuthenticatedError()

        return self._refresh_and_store(refresh_token)

    def _refresh_and_store(self, refresh_token: str) -> str:
        """POST refresh_token grant and persist the response."""
        config = get_config()
        if not config.is_configured():
            raise ConfigurationError("OAuth credentials not configured.")

        oauth_flow = OAuthFlow(
            client_id=config.get("client_id"),
            client_secret=config.get("client_secret"),
        )
        try:
            token_response = oauth_flow.refresh_access_token(refresh_token)
        except OAuthError as e:
            if is_refresh_auth_failure(e):
                raise TokenExpiredError() from e
            raise

        access_token = token_response.get("access_token")
        if not access_token:
            raise OAuthError("Token refresh failed: no access_token in response")

        self.store_tokens(
            access_token=access_token,
            refresh_token=token_response.get("refresh_token", refresh_token),
            expires_in=token_response.get("expires_in", DEFAULT_TOKEN_EXPIRY),
            token_type=token_response.get("token_type", "Bearer"),
        )
        return access_token


def get_token_manager() -> TokenManager:
    """Get global token manager instance.

    Returns:
        TokenManager instance.
    """
    return TokenManager()
