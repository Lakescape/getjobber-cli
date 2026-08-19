"""Tests for automatic OAuth token refresh."""

from unittest.mock import Mock, patch

import pytest
import requests
from typer.testing import CliRunner

from getjobber_cli.api.client import GraphQLClient, get_authenticated_client
from getjobber_cli.auth.oauth import OAuthFlow, is_refresh_auth_failure
from getjobber_cli.auth.token_manager import (
    AUTH_STATUS_AUTHENTICATED,
    AUTH_STATUS_REFRESHABLE,
    AUTH_STATUS_UNAUTHENTICATED,
    TokenManager,
)
from getjobber_cli.cli import app
from getjobber_cli.commands import job_commands, query_commands
from getjobber_cli.constants import OAUTH_TOKEN_URL, TOKEN_EXPIRY_BUFFER
from getjobber_cli.utils.errors import NotAuthenticatedError, OAuthError, TokenExpiredError

NOW = 1_700_000_000
runner = CliRunner()


@pytest.fixture
def token_manager(tmp_path, monkeypatch):
    """Token manager that stores credentials on disk (no OS keyring)."""
    monkeypatch.setattr(TokenManager, "_check_keyring_available", lambda self: False)
    return TokenManager(config_dir=tmp_path)


@pytest.fixture
def configured_oauth(monkeypatch):
    """OAuth client_id/secret are present without touching the real config file."""
    config = Mock()
    config.is_configured.return_value = True
    config.get.side_effect = lambda key, default=None: {
        "client_id": "test_client_id",
        "client_secret": "test_client_secret",
    }.get(key, default)
    monkeypatch.setattr("getjobber_cli.auth.token_manager.get_config", lambda: config)
    return config


def _store_tokens(token_manager, *, access="old_access", refresh="stored_refresh", expires_in=3600):
    token_manager.store_tokens(access, refresh, expires_in=expires_in)


def _mock_refresh_response(monkeypatch, payload=None, side_effect=None):
    mock_flow = Mock()
    if side_effect is not None:
        mock_flow.refresh_access_token.side_effect = side_effect
    else:
        mock_flow.refresh_access_token.return_value = payload or {
            "access_token": "new_access",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
    monkeypatch.setattr(
        "getjobber_cli.auth.token_manager.OAuthFlow",
        lambda **kwargs: mock_flow,
    )
    return mock_flow


class TestEnsureAccessToken:
    def test_auto_refresh_on_stale_access_token(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW + 3600)
        mock_flow = _mock_refresh_response(monkeypatch)

        token = token_manager.ensure_access_token()

        assert token == "new_access"
        mock_flow.refresh_access_token.assert_called_once_with("stored_refresh")
        stored = token_manager.get_tokens()
        assert stored["access_token"] == "new_access"
        assert stored["refresh_token"] == "stored_refresh"

    def test_auto_refresh_within_expiry_buffer(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        monkeypatch.setattr(
            "getjobber_cli.auth.token_manager.time.time",
            lambda: NOW + 3600 - TOKEN_EXPIRY_BUFFER,
        )
        mock_flow = _mock_refresh_response(monkeypatch)

        assert token_manager.ensure_access_token() == "new_access"
        mock_flow.refresh_access_token.assert_called_once()

    def test_keeps_old_refresh_token_when_jobber_omits_one(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        mock_flow = _mock_refresh_response(
            monkeypatch,
            payload={"access_token": "rotated_access", "expires_in": 3600},
        )

        token_manager.ensure_access_token()

        mock_flow.refresh_access_token.assert_called_once()
        assert token_manager.get_tokens()["refresh_token"] == "stored_refresh"

    def test_stores_new_refresh_token_when_returned(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        _mock_refresh_response(
            monkeypatch,
            payload={
                "access_token": "rotated_access",
                "refresh_token": "rotated_refresh",
                "expires_in": 3600,
            },
        )

        token_manager.ensure_access_token()
        assert token_manager.get_tokens()["refresh_token"] == "rotated_refresh"

    def test_no_refresh_when_access_token_still_valid(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, access="fresh_access", expires_in=3600)
        mock_flow = _mock_refresh_response(monkeypatch)

        token = token_manager.ensure_access_token()

        assert token == "fresh_access"
        mock_flow.refresh_access_token.assert_not_called()

    def test_login_required_when_refresh_token_missing(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, refresh="", expires_in=-10)

        with pytest.raises(NotAuthenticatedError) as exc:
            token_manager.ensure_access_token()

        assert "login" in str(exc.value).lower()

    def test_login_required_when_no_tokens_stored(self, token_manager):
        with pytest.raises(NotAuthenticatedError) as exc:
            token_manager.ensure_access_token()
        assert "login" in str(exc.value).lower()

    def test_login_required_when_refresh_rejected(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        _mock_refresh_response(
            monkeypatch,
            side_effect=OAuthError("The refresh token is invalid", error_code="invalid_grant"),
        )

        with pytest.raises(TokenExpiredError) as exc:
            token_manager.ensure_access_token()

        assert "login" in str(exc.value).lower()

    def test_network_error_does_not_say_login(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        _mock_refresh_response(
            monkeypatch,
            side_effect=OAuthError(
                "Network error during token refresh: [Errno -2] Name or service not known"
            ),
        )

        with pytest.raises(OAuthError) as exc:
            token_manager.ensure_access_token()

        message = str(exc.value).lower()
        assert "login" not in message
        assert "network" in message


class TestAuthStatus:
    def test_authenticated(self, token_manager, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        assert token_manager.get_auth_status() == AUTH_STATUS_AUTHENTICATED

    def test_refreshable_when_access_expired(self, token_manager, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        assert token_manager.get_auth_status() == AUTH_STATUS_REFRESHABLE

    def test_unauthenticated_when_refresh_missing(self, token_manager, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, refresh="", expires_in=-10)
        assert token_manager.get_auth_status() == AUTH_STATUS_UNAUTHENTICATED

    def test_unauthenticated_when_no_tokens(self, token_manager):
        assert token_manager.get_auth_status() == AUTH_STATUS_UNAUTHENTICATED

    def test_status_command_distinguishes_states(self, token_manager, monkeypatch):
        monkeypatch.setattr(
            "getjobber_cli.commands.auth_commands.get_token_manager", lambda: token_manager
        )
        config = Mock()
        config.is_configured.return_value = False
        monkeypatch.setattr("getjobber_cli.commands.auth_commands.get_config", lambda: config)

        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        result = runner.invoke(app, ["auth", "status"])
        assert result.exit_code == 0
        assert "Authenticated" in result.output
        assert "Run 'getjobber-cli login'" not in result.output

        _store_tokens(token_manager, expires_in=-10)
        result = runner.invoke(app, ["auth", "status"])
        assert result.exit_code == 0
        assert "Access token expired (refresh available)" in result.output
        assert "Run 'getjobber-cli login'" not in result.output

        token_manager.clear_tokens()
        result = runner.invoke(app, ["auth", "status"])
        assert result.exit_code == 0
        assert "Not authenticated" in result.output
        assert "login" in result.output.lower()


class TestAuthRefreshCommand:
    def test_network_error_does_not_recommend_login(
        self, token_manager, configured_oauth, monkeypatch
    ):
        monkeypatch.setattr(
            "getjobber_cli.commands.auth_commands.get_token_manager", lambda: token_manager
        )
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        _mock_refresh_response(
            monkeypatch,
            side_effect=OAuthError("Network error during token refresh: DNS failure"),
        )

        result = runner.invoke(app, ["auth", "refresh"])

        assert result.exit_code == 1
        assert "Token refresh failed" in result.output
        assert "login" not in result.output.lower()

    def test_invalid_grant_recommends_login(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr(
            "getjobber_cli.commands.auth_commands.get_token_manager", lambda: token_manager
        )
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        _mock_refresh_response(
            monkeypatch,
            side_effect=OAuthError("Invalid refresh token", error_code="invalid_grant"),
        )

        result = runner.invoke(app, ["auth", "refresh"])

        assert result.exit_code == 1
        assert "login" in result.output.lower()


class TestGetAuthenticatedClient:
    def test_jobs_path_refreshes_expired_token(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.api.client.get_token_manager", lambda: token_manager)
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, access="expired_access", expires_in=-10)
        mock_flow = _mock_refresh_response(monkeypatch)

        client = job_commands._get_authenticated_client()

        mock_flow.refresh_access_token.assert_called_once_with("stored_refresh")
        auth_header = client.client.transport.headers["Authorization"]
        assert auth_header == "Bearer new_access"

    def test_query_path_refreshes_expired_token(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.api.client.get_token_manager", lambda: token_manager)
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        _mock_refresh_response(monkeypatch)

        client = query_commands._get_authenticated_client()
        assert client.client.transport.headers["Authorization"] == "Bearer new_access"

    def test_no_refresh_when_access_token_valid(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.api.client.get_token_manager", lambda: token_manager)
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, access="fresh_access", expires_in=3600)
        mock_flow = _mock_refresh_response(monkeypatch)

        client = get_authenticated_client()

        mock_flow.refresh_access_token.assert_not_called()
        assert client.client.transport.headers["Authorization"] == "Bearer fresh_access"


class TestGraphQL401Retry:
    def test_query_refreshes_once_on_401(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=3600)
        mock_flow = _mock_refresh_response(monkeypatch)

        with patch("getjobber_cli.api.client.execute_query") as mock_execute:
            mock_execute.side_effect = [
                NotAuthenticatedError("Authentication failed. Access token was rejected."),
                {"jobs": {"nodes": []}},
            ]
            client = GraphQLClient("old_access", token_manager=token_manager)
            result = client.query("{ jobs { nodes { id } } }")

        assert result == {"jobs": {"nodes": []}}
        mock_flow.refresh_access_token.assert_called_once()
        assert mock_execute.call_count == 2


class TestOAuthRefreshRequest:
    def test_posts_refresh_token_grant(self):
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"access_token": "new", "expires_in": 3600}

        with patch(
            "getjobber_cli.auth.oauth.requests.post", return_value=mock_response
        ) as mock_post:
            flow = OAuthFlow("client-id", "client-secret")
            result = flow.refresh_access_token("refresh-abc")

        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert args[0] == OAUTH_TOKEN_URL
        assert kwargs["data"]["grant_type"] == "refresh_token"
        assert kwargs["data"]["refresh_token"] == "refresh-abc"
        assert kwargs["data"]["client_id"] == "client-id"
        assert kwargs["data"]["client_secret"] == "client-secret"
        assert result["access_token"] == "new"

    def test_network_error_is_not_auth_failure(self):
        with patch(
            "getjobber_cli.auth.oauth.requests.post",
            side_effect=requests.exceptions.ConnectionError("DNS failure"),
        ):
            flow = OAuthFlow("client-id", "client-secret")
            with pytest.raises(OAuthError) as exc:
                flow.refresh_access_token("refresh-abc")

        assert is_refresh_auth_failure(exc.value) is False
        assert "login" not in str(exc.value).lower()
        assert "network" in str(exc.value).lower()

    def test_invalid_grant_is_auth_failure(self):
        mock_response = Mock()
        mock_response.status_code = 400
        mock_response.content = b'{"error":"invalid_grant"}'
        mock_response.json.return_value = {
            "error": "invalid_grant",
            "error_description": "Invalid refresh token",
        }

        with patch("getjobber_cli.auth.oauth.requests.post", return_value=mock_response):
            flow = OAuthFlow("client-id", "client-secret")
            with pytest.raises(OAuthError) as exc:
                flow.refresh_access_token("refresh-abc")

        assert is_refresh_auth_failure(exc.value) is True
        assert exc.value.error_code == "invalid_grant"


class TestJobsCommandRefresh:
    def test_list_jobs_succeeds_after_refresh(self, token_manager, configured_oauth, monkeypatch):
        monkeypatch.setattr("getjobber_cli.api.client.get_token_manager", lambda: token_manager)
        monkeypatch.setattr("getjobber_cli.auth.token_manager.time.time", lambda: NOW)
        _store_tokens(token_manager, expires_in=-10)
        mock_flow = _mock_refresh_response(monkeypatch)

        mock_gql = Mock()
        mock_gql.query.return_value = {"jobs": {"nodes": []}}
        monkeypatch.setattr(
            "getjobber_cli.api.client.GraphQLClient",
            lambda *args, **kwargs: mock_gql,
        )

        job_commands.list_jobs(limit=5, status=None, format="json")

        mock_flow.refresh_access_token.assert_called_once_with("stored_refresh")
        mock_gql.query.assert_called_once()
