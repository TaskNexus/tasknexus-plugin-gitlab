from plugin_system.base import (
    PluginThirdPartyAccountProvider,
    PluginUrlMount,
    ProjectPluginConfigHandler,
    TaskNexusPlugin,
)

PLUGIN_ID = "gitlab"


class GitLabPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "GitLab 集成"
    version = "1.0.0"
    description = (
        "提供项目级 GitLab OAuth 应用配置、个人多项目 GitLab 账号绑定与令牌自动刷新，"
        "以及工作流执行时的 AUTH_GITLAB_* 环境变量自动注入。"
    )

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_gitlab.apps.GitLabConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/auth/gitlab/", urlconf="tasknexus_gitlab.auth_urls"),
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
