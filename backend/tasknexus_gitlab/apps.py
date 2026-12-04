from django.apps import AppConfig


class GitLabConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tasknexus_gitlab"
    label = "gitlab"
    verbose_name = "TaskNexus GitLab 集成"
