from plugin_system.base import (
    PluginGitProvider,
    PluginParamControlType,
    PluginThirdPartyAccountProvider,
    PluginUrlMount,
    PluginWorkflowTriggerType,
    ProjectPluginConfigHandler,
    TaskNexusPlugin,
)

PLUGIN_ID = "gitlab"


class GitLabPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "GitLab 集成"
    version = "1.1.0"
    description = (
        "提供项目级 GitLab OAuth 与 Access Token 配置、仓库下拉搜索、GitLab 仓库参数控件、"
        "个人多项目 GitLab 账号绑定与令牌自动刷新，以及工作流执行时的 AUTH_GITLAB_* 环境变量自动注入。"
    )

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_gitlab.apps.GitLabConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/auth/gitlab/", urlconf="tasknexus_gitlab.auth_urls"),
            PluginUrlMount(prefix="api/gitlab/", urlconf="tasknexus_gitlab.urls"),
        ]

    def get_project_config_handler(self) -> ProjectPluginConfigHandler:
        from .config_schema import GitLabProjectConfigHandler

        return GitLabProjectConfigHandler()

    def get_third_party_account_providers(self) -> list[PluginThirdPartyAccountProvider]:
        from .config_schema import is_project_gitlab_configured
        from .oauth import (
            build_gitlab_auth_environment,
            get_gitlab_access_token_for_user,
            is_user_gitlab_bound_for_project,
        )

        return [
            PluginThirdPartyAccountProvider(
                key=PLUGIN_ID,
                label_zh="GitLab 账号",
                label_en="GitLab account",
                is_project_configured=is_project_gitlab_configured,
                is_user_bound=is_user_gitlab_bound_for_project,
                build_auth_environment=build_gitlab_auth_environment,
                get_credentials=get_gitlab_access_token_for_user,
                unconfigured_message="当前项目尚未配置 GitLab OAuth，请联系项目管理员在插件配置中完成设置。",
                unbound_message="当前工作流需要当前项目的 GitLab 授权，请先在个人设置绑定该项目对应的 GitLab 账号。",
            )
        ]

    def get_git_providers(self) -> list[PluginGitProvider]:
        from .config_schema import (
            get_gitlab_project_access_token,
            get_gitlab_project_base_url,
            is_project_gitlab_token_configured,
        )
        from .repositories import list_gitlab_repositories

        return [
            PluginGitProvider(
                key=PLUGIN_ID,
                label_zh="GitLab",
                label_en="GitLab",
                is_project_configured=is_project_gitlab_token_configured,
                resolve_project_token=get_gitlab_project_access_token,
                list_repositories=list_gitlab_repositories,
                get_base_url=get_gitlab_project_base_url,
            )
        ]

    def get_param_control_types(self) -> list[PluginParamControlType]:
        return [
            PluginParamControlType(
                key="gitlab_project",
                supported_value_types=("int",),
                multi_value_default=False,
                label_zh="GitLab 仓库（项目 ID）",
                label_en="GitLab repository (Project ID)",
            ),
            PluginParamControlType(
                key="gitlab_repository",
                supported_value_types=("string",),
                multi_value_default=False,
                label_zh="GitLab 仓库（地址）",
                label_en="GitLab repository (URL)",
            ),
            PluginParamControlType(
                key="gitlab_repositories",
                supported_value_types=("string",),
                multi_value_default=True,
                label_zh="GitLab 仓库（多选）",
                label_en="GitLab repositories (Multi)",
            ),
        ]

    def get_services(self) -> dict:
        from .oauth import get_gitlab_access_token_for_user
        from .repositories import (
            get_gitlab_file_content,
            list_gitlab_branches,
            list_gitlab_repositories,
            list_gitlab_tree,
        )

        return {
            "gitlab.oauth": {
                "get_access_token": get_gitlab_access_token_for_user,
            },
            "gitlab.repositories": {
                "list_repositories": list_gitlab_repositories,
                "list_branches": list_gitlab_branches,
                "list_tree": list_gitlab_tree,
                "get_file_content": get_gitlab_file_content,
            },
        }

    def get_workflow_trigger_types(self) -> list[PluginWorkflowTriggerType]:
        from .triggers import get_gitlab_workflow_trigger_types

        return get_gitlab_workflow_trigger_types()
