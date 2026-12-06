from django.urls import path

from .views import GitLabTestTokenView

urlpatterns = [
    path("projects/<int:project_id>/test-token/", GitLabTestTokenView.as_view(), name="gitlab-test-token"),
]
