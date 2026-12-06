from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APITestCase

from projects.models import Project, ProjectMember, ProjectPluginConfig
from tasks.serializers import CreateTaskSerializer
from tasks.third_party_accounts import build_required_auth_environment_for_user
from time_utils.utils import now
from users.gitlab_oauth import get_gitlab_access_token_for_user as host_get_gitlab_token
from users.models import ExternalUserIdentity
from workflows.models import WorkflowDefinition

from .config_schema import (
    PLUGIN_ID,
    get_gitlab_project_access_token,
    get_gitlab_project_credentials,
    is_same_gitlab_host,
)
from .oauth import get_gitlab_access_token_for_user, project_identity_scope
from .plugin import GitLabPlugin
from .repositories import list_gitlab_repositories
from .tokens import decrypt_token, encrypt_token

User = get_user_model()


class GitLabPluginTests(APITestCase):
    def setUp(self):
        from plugin_system.loader import invalidate_plugin_runtime_cache
        from plugin_system.models import InstalledPlugin

        InstalledPlugin.objects.update_or_create(
            plugin_id=PLUGIN_ID,
            defaults={
                "name": "GitLab 集成",
                "version": "1.1.0",
                "enabled": True,
                "manifest": {"id": PLUGIN_ID, "version": "1.1.0"},
            },
        )
        invalidate_plugin_runtime_cache(PLUGIN_ID)
        self.user = User.objects.create_user(username="gitlab-dev", password="pass123")
        self.other_user = User.objects.create_user(username="gitlab-other", password="pass123")
        self.outsider = User.objects.create_user(username="gitlab-outsider", password="pass123")
        self.project_alpha = Project.objects.create(
            name="Alpha Project",
            description="",
            created_by=self.user,
        )
        self.project_beta = Project.objects.create(
            name="Beta Project",
            description="",
            created_by=self.user,
        )
        ProjectMember.objects.create(project=self.project_alpha, user=self.user, role="OWNER")
        ProjectMember.objects.create(project=self.project_alpha, user=self.other_user, role="DEVELOPER")
        ProjectMember.objects.create(project=self.project_beta, user=self.user, role="OWNER")

    def _configure_project(
        self,
        project,
        *,
        base_url="https://git-a.example.com",
        client_id="client-a",
        client_secret="secret-a",
        redirect_uri="https://tasknexus.example.com/auth/gitlab/callback",
        scopes="api read_repository",
    ):
        self.client.force_authenticate(user=self.user)
        response = self.client.patch(
            f"/api/projects/{project.id}/plugins/gitlab/config/",
            {
                "config": {
                    "base_url": base_url,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": redirect_uri,
                    "scopes": scopes,
                }
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK, response.data)
        return response

    def _bind_user_in_project(
        self,
        user,
        project,
        *,
        gitlab_user_id="1001",
        username="octocat",
        access_token="access-a",
        refresh_token="refresh-a",
    ):
        self.client.force_authenticate(user=user)
        login_resp = self.client.get(f"/api/auth/gitlab/login_url/?project_id={project.id}")
        self.assertEqual(login_resp.status_code, status.HTTP_200_OK, login_resp.data)
        state = login_resp.data["state"]
        with patch(
            "tasknexus_gitlab.oauth.GitLabOAuthService.exchange_code_for_token",
            return_value={
                "access_token": access_token,
                "refresh_token": refresh_token,
                "token_type": "bearer",
                "expires_in": 7200,
                "scope": "api read_repository",
            },
        ), patch(
            "tasknexus_gitlab.oauth.GitLabOAuthService.get_user_info",
            return_value={
                "id": gitlab_user_id,
                "username": username,
                "name": f"Name {username}",
                "avatar_url": "https://git.example.com/avatar.png",
                "web_url": f"https://git.example.com/{username}",
            },
        ):
            return self.client.post(
                "/api/auth/gitlab/bind/",
                {"code": "code-123", "state": state},
                format="json",
            )

    def test_project_config_encrypts_masks_and_preserves_client_secret(self):
        first = self._configure_project(
            self.project_alpha,
            base_url="https://git-a.example.com///",
            client_id="client-a",
            client_secret="super-secret-alpha",
        )
        self.assertEqual(first.data["config"]["base_url"], "https://git-a.example.com")
        self.assertEqual(first.data["config"]["client_secret"], "super-***")
        self.assertTrue(first.data["config"]["has_client_secret"])
        self.assertTrue(first.data["config"]["configured"])

        stored = ProjectPluginConfig.objects.get(project=self.project_alpha, plugin_id=PLUGIN_ID)
        self.assertNotIn("client_secret", stored.config)
        self.assertNotEqual(stored.secrets["client_secret_encrypted"], "super-secret-alpha")

        second = self._configure_project(
            self.project_alpha,
            base_url="https://git-a.example.com",
            client_id="client-a-2",
            client_secret="super-***",
            scopes="read_api",
        )
        self.assertEqual(second.data["config"]["client_id"], "client-a-2")
        credentials = get_gitlab_project_credentials(self.project_alpha)
        self.assertEqual(credentials["client_secret"], "super-secret-alpha")
        self.assertEqual(credentials["scopes"], "read_api")

    def test_user_can_bind_multiple_gitlabs_across_projects_independently(self):
        self._configure_project(
            self.project_alpha,
            base_url="https://git-a.example.com",
            client_id="client-a",
            client_secret="secret-a",
        )
        self._configure_project(
            self.project_beta,
            base_url="https://git-b.example.com",
            client_id="client-b",
            client_secret="secret-b",
        )

        alpha_bind = self._bind_user_in_project(
            self.user,
            self.project_alpha,
            gitlab_user_id="1001",
            username="alice-a",
            access_token="token-alpha",
            refresh_token="refresh-alpha",
        )
        self.assertEqual(alpha_bind.status_code, status.HTTP_200_OK)
        self.assertTrue(alpha_bind.data["bound"])
        self.assertEqual(alpha_bind.data["project_id"], self.project_alpha.id)
        self.assertNotIn("token-alpha", str(alpha_bind.data))

        beta_bind = self._bind_user_in_project(
            self.user,
            self.project_beta,
            gitlab_user_id="2002",
            username="alice-b",
            access_token="token-beta",
            refresh_token="refresh-beta",
        )
        self.assertEqual(beta_bind.status_code, status.HTTP_200_OK)
        self.assertEqual(beta_bind.data["project_id"], self.project_beta.id)

        accounts_resp = self.client.get("/api/auth/gitlab/accounts/")
        self.assertEqual(accounts_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(len(accounts_resp.data["items"]), 2)
        by_project = {item["project_id"]: item for item in accounts_resp.data["items"]}
        self.assertEqual(by_project[self.project_alpha.id]["base_url"], "https://git-a.example.com")
        self.assertEqual(by_project[self.project_alpha.id]["gitlab_username"], "alice-a")
        self.assertEqual(by_project[self.project_beta.id]["base_url"], "https://git-b.example.com")
        self.assertEqual(by_project[self.project_beta.id]["gitlab_username"], "alice-b")

        with patch("tasknexus_gitlab.oauth.GitLabOAuthService.revoke_token") as revoke_mock:
            unbind_resp = self.client.post(
                "/api/auth/gitlab/unbind/",
                {"project_id": self.project_alpha.id},
                format="json",
            )
        self.assertEqual(unbind_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(revoke_mock.call_count, 2)

        alpha_status = self.client.get(f"/api/auth/gitlab/status/?project_id={self.project_alpha.id}")
        beta_status = self.client.get(f"/api/auth/gitlab/status/?project_id={self.project_beta.id}")
        self.assertFalse(alpha_status.data["bound"])
        self.assertTrue(beta_status.data["bound"])

    def test_duplicate_identity_rejected_within_same_project_and_outsider_denied(self):
        self._configure_project(self.project_alpha)
        first = self._bind_user_in_project(self.user, self.project_alpha, gitlab_user_id="999")
        self.assertEqual(first.status_code, status.HTTP_200_OK)

        duplicate = self._bind_user_in_project(self.other_user, self.project_alpha, gitlab_user_id="999")
        self.assertEqual(duplicate.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("已绑定", str(duplicate.data))

        self.client.force_authenticate(user=self.outsider)
        denied = self.client.get(f"/api/auth/gitlab/login_url/?project_id={self.project_alpha.id}")
        self.assertEqual(denied.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("无权", str(denied.data))

    def test_login_url_uses_project_specific_oauth_config(self):
        self._configure_project(
            self.project_beta,
            base_url="https://git-beta.internal",
            client_id="beta-client",
            client_secret="beta-secret",
            redirect_uri="https://tn.internal/auth/gitlab/callback",
            scopes="api read_user",
        )
        self.client.force_authenticate(user=self.user)
        response = self.client.get(f"/api/auth/gitlab/login_url/?project_id={self.project_beta.id}")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        parsed = urlparse(response.data["authorize_url"])
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.netloc, "git-beta.internal")
        self.assertEqual(query["client_id"], ["beta-client"])
        self.assertEqual(query["scope"], ["api read_user"])

    def test_expiring_token_refreshes_and_injects_project_auth_environment(self):
        self._configure_project(
            self.project_alpha,
            base_url="https://git-a.example.com",
            client_id="client-a",
            client_secret="secret-a",
        )
        self._bind_user_in_project(
            self.user,
            self.project_alpha,
            gitlab_user_id="777",
            username="dev777",
            access_token="old-access",
            refresh_token="old-refresh",
        )
        identity = ExternalUserIdentity.objects.get(
            user=self.user,
            provider=PLUGIN_ID,
            scope=project_identity_scope(self.project_alpha.id),
        )
        extra = dict(identity.extra)
        extra["expires_at"] = (now() - timedelta(minutes=2)).isoformat()
        identity.extra = extra
        identity.save(update_fields=["extra"])

        workflow = WorkflowDefinition.objects.create(
            name="Alpha GitLab Flow",
            key="alpha_gitlab_flow",
            project=self.project_alpha,
            graph_data={"required_third_party_accounts": ["gitlab"]},
            pipeline_tree={},
            created_by=self.user,
        )

        serializer = CreateTaskSerializer(
            data={"name": "Alpha Task", "workflow": workflow.id, "context": {}},
            context={"request": SimpleNamespace(user=self.user)},
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)

        with patch(
            "tasknexus_gitlab.oauth.GitLabOAuthService.refresh_access_token",
            return_value={
                "access_token": "refreshed-access",
                "refresh_token": "refreshed-refresh",
                "token_type": "bearer",
                "expires_in": 7200,
                "scope": "api",
            },
        ) as refresh_mock:
            environment = build_required_auth_environment_for_user(self.user, workflow)

        refresh_mock.assert_called_once_with("old-refresh")
        self.assertEqual(environment["AUTH_GITLAB_BASE_URL"], "https://git-a.example.com")
        self.assertEqual(environment["AUTH_GITLAB_ACCESS_TOKEN"], "refreshed-access")
        self.assertEqual(environment["AUTH_GITLAB_USER_ID"], "777")
        self.assertEqual(environment["AUTH_GITLAB_USERNAME"], "dev777")
        self.assertNotIn("AUTH_GITLAB_REFRESH_TOKEN", environment)

        compat_token = host_get_gitlab_token(self.user)
        self.assertEqual(compat_token["access_token"], "refreshed-access")

        identity.refresh_from_db()
        self.assertEqual(decrypt_token(identity.extra["access_token_encrypted"]), "refreshed-access")
        self.assertEqual(decrypt_token(identity.extra["refresh_token_encrypted"]), "refreshed-refresh")
        self.assertEqual(encrypt_token(""), "")
        self.assertEqual(get_gitlab_access_token_for_user(self.user, self.project_alpha)["access_token"], "refreshed-access")

    def test_access_token_encrypts_masks_preserves_clears_and_checks_same_host(self):
        self.client.force_authenticate(user=self.user)
        save_resp = self.client.patch(
            f"/api/projects/{self.project_alpha.id}/plugins/gitlab/config/",
            {
                "config": {
                    "base_url": "https://git.gem.io",
                    "access_token": "glpat-secret-token-123",
                }
            },
            format="json",
        )
        self.assertEqual(save_resp.status_code, status.HTTP_200_OK, save_resp.data)
        self.assertEqual(save_resp.data["config"]["access_token"], "glpat-***")
        self.assertTrue(save_resp.data["config"]["has_access_token"])

        stored = ProjectPluginConfig.objects.get(project=self.project_alpha, plugin_id=PLUGIN_ID)
        self.assertNotIn("access_token", stored.config)
        self.assertNotEqual(stored.secrets["access_token_encrypted"], "glpat-secret-token-123")

        self.assertTrue(is_same_gitlab_host("http://git.gem.io/fir/main.git", "https://git.gem.io"))
        self.assertTrue(is_same_gitlab_host("https://git.gem.io:443/fir/main", "http://git.gem.io:80"))
        self.assertFalse(is_same_gitlab_host("https://git.gem.io:8443/fir/main", "https://git.gem.io"))
        self.assertFalse(is_same_gitlab_host("https://github.com/org/repo.git", "https://git.gem.io"))

        self.assertEqual(
            get_gitlab_project_access_token(self.project_alpha, "http://git.gem.io/fir/main.git"),
            "glpat-secret-token-123",
        )
        self.assertEqual(
            get_gitlab_project_access_token(self.project_alpha, "https://github.com/org/repo.git"),
            "",
        )

        preserve_resp = self.client.patch(
            f"/api/projects/{self.project_alpha.id}/plugins/gitlab/config/",
            {
                "config": {
                    "base_url": "https://git.gem.io",
                    "access_token": "glpat-***",
                }
            },
            format="json",
        )
        self.assertEqual(preserve_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(
            get_gitlab_project_access_token(self.project_alpha),
            "glpat-secret-token-123",
        )

        clear_resp = self.client.patch(
            f"/api/projects/{self.project_alpha.id}/plugins/gitlab/config/",
            {"config": {"clear_access_token": True}},
            format="json",
        )
        self.assertEqual(clear_resp.status_code, status.HTTP_200_OK)
        self.assertFalse(clear_resp.data["config"]["has_access_token"])
        self.assertEqual(get_gitlab_project_access_token(self.project_alpha), "")

    def test_list_repositories_and_test_token_endpoint_and_plugin_metadata(self):
        self.client.force_authenticate(user=self.user)
        self.client.patch(
            f"/api/projects/{self.project_alpha.id}/plugins/gitlab/config/",
            {
                "config": {
                    "base_url": "https://git.gem.io",
                    "access_token": "glpat-repo-token",
                }
            },
            format="json",
        )

        fake_projects_resp = SimpleNamespace(
            status_code=200,
            headers={"X-Total": "12"},
            json=lambda: [
                {
                    "id": 42,
                    "name": "main",
                    "path_with_namespace": "fir/main",
                    "http_url_to_repo": "https://git.gem.io/fir/main.git",
                    "web_url": "https://git.gem.io/fir/main",
                    "default_branch": "develop",
                }
            ],
        )
        fake_user_resp = SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {"username": "ci-bot"},
        )

        with patch("tasknexus_gitlab.repositories.requests.get", return_value=fake_projects_resp) as get_mock:
            repos = list_gitlab_repositories(self.project_alpha, search="fir", page=1, per_page=20)
        self.assertEqual(len(repos), 1)
        self.assertEqual(repos[0]["id"], 42)
        self.assertEqual(repos[0]["full_path"], "fir/main")
        self.assertEqual(repos[0]["repo_url"], "https://git.gem.io/fir/main.git")
        self.assertEqual(get_mock.call_args.kwargs["headers"]["PRIVATE-TOKEN"], "glpat-repo-token")
        self.assertEqual(get_mock.call_args.kwargs["params"]["search"], "fir")

        with patch(
            "tasknexus_gitlab.repositories.requests.get",
            side_effect=[fake_projects_resp, fake_user_resp],
        ):
            test_resp = self.client.post(
                f"/api/gitlab/projects/{self.project_alpha.id}/test-token/",
                {},
                format="json",
            )
        self.assertEqual(test_resp.status_code, status.HTTP_200_OK, test_resp.data)
        self.assertTrue(test_resp.data["ok"])
        self.assertEqual(test_resp.data["repository_count"], 12)
        self.assertEqual(test_resp.data["username"], "ci-bot")

        self.client.force_authenticate(user=self.outsider)
        denied_resp = self.client.post(
            f"/api/gitlab/projects/{self.project_alpha.id}/test-token/",
            {"access_token": "glpat-x"},
            format="json",
        )
        self.assertEqual(denied_resp.status_code, status.HTTP_403_FORBIDDEN)

        plugin = GitLabPlugin()
        self.assertEqual([provider.key for provider in plugin.get_git_providers()], ["gitlab"])
        self.assertEqual(
            [control.key for control in plugin.get_param_control_types()],
            ["gitlab_project", "gitlab_repository", "gitlab_repositories"],
        )
