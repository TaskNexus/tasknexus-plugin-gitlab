from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import GitLabOAuthViewSet

router = DefaultRouter()
router.register(r"", GitLabOAuthViewSet, basename="gitlab-oauth")

urlpatterns = [
    path("", include(router.urls)),
]
