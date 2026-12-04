from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from users.models import ExternalUserIdentity

from .config_schema import PLUGIN_ID, get_gitlab_project_credentials
from .oauth import (
    GitLabOAuthError,
    GitLabOAuthService,
    bind_gitlab_account,
    create_gitlab_oauth_state,
    get_accessible_project_for_user,
    list_user_gitlab_accounts,
    project_identity_scope,
    serialize_gitlab_binding,
    unbind_gitlab_account,
)


class GitLabOAuthViewSet(viewsets.ViewSet):
    permission_classes = [permissions.IsAuthenticated]

    @action(detail=False, methods=["get"], url_path="accounts")
    def accounts(self, request):
        return Response({"items": list_user_gitlab_accounts(request.user)})

    @action(detail=False, methods=["get"], url_path="login_url")
    def login_url(self, request):
        raw_project_id = request.query_params.get("project_id")
        try:
            project = get_accessible_project_for_user(request.user, raw_project_id)
            credentials = get_gitlab_project_credentials(project)
            state = create_gitlab_oauth_state(request.user.id, project.id)
            authorize_url = GitLabOAuthService(credentials).get_authorize_url(state=state)
            return Response(
                {
                    "authorize_url": authorize_url,
                    "state": state,
                    "project_id": project.id,
                }
            )
        except GitLabOAuthError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    @action(detail=False, methods=["get"])
    def status(self, request):
        raw_project_id = request.query_params.get("project_id")
        try:
            project = get_accessible_project_for_user(request.user, raw_project_id)
        except GitLabOAuthError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        credentials = get_gitlab_project_credentials(project)
        identity = ExternalUserIdentity.objects.filter(
            user=request.user,
            provider=PLUGIN_ID,
            scope=project_identity_scope(project.id),
        ).first()
        return Response(
            serialize_gitlab_binding(
                identity,
                project=project,
                configured=credentials["configured"],
                config_base_url=credentials["base_url"],
            )
        )

    @action(detail=False, methods=["post"])
    def bind(self, request):
        code = str(request.data.get("code") or "").strip()
        state = str(request.data.get("state") or "").strip()
        try:
            identity, project = bind_gitlab_account(request.user, code=code, state=state)
            credentials = get_gitlab_project_credentials(project)
            return Response(
                serialize_gitlab_binding(
                    identity,
                    project=project,
                    configured=credentials["configured"],
                    config_base_url=credentials["base_url"],
                )
            )
        except ValidationError as exc:
            return Response(exc.detail, status=status.HTTP_400_BAD_REQUEST)
        except GitLabOAuthError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    @action(detail=False, methods=["post"])
    def unbind(self, request):
        raw_project_id = request.data.get("project_id") or request.query_params.get("project_id")
        try:
            project = get_accessible_project_for_user(request.user, raw_project_id)
            unbind_gitlab_account(request.user, project)
            return Response({"message": "GitLab 账号已解绑", "project_id": project.id})
        except GitLabOAuthError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
