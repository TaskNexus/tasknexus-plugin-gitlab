from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import unittest

from tasknexus_gitlab.triggers import (
    evaluate_merge_request_webhook,
    evaluate_pipeline_webhook,
    evaluate_push_webhook,
    evaluate_release_webhook,
    evaluate_tag_push_webhook,
    get_gitlab_workflow_trigger_types,
    validate_merge_request_config,
    validate_pipeline_config,
    validate_push_config,
    validate_release_config,
    validate_tag_push_config,
    verify_gitlab_webhook,
)
from tasknexus_gitlab.webhooks import (
    cleanup_gitlab_project_hook,
    sync_gitlab_project_hook,
)


def _make_request(payload, headers=None):
    return SimpleNamespace(data=payload, headers=headers or {})


class GitLabTriggerTests(unittest.TestCase):
    def test_trigger_catalog_exposes_five_event_types(self):
        keys = [item.key for item in get_gitlab_workflow_trigger_types()]
        self.assertEqual(keys, ["push", "merge_request", "tag_push", "pipeline", "release"])

    def test_verify_gitlab_webhook_token(self):
        trigger = SimpleNamespace(secret_encrypted="enc")
        with patch("tasknexus_gitlab.triggers.resolve_trigger_secret", return_value="secret-123"):
            verify_gitlab_webhook(
                _make_request({}, {"X-Gitlab-Token": "secret-123"}),
                trigger,
                {},
            )
            with self.assertRaises(PermissionError):
                verify_gitlab_webhook(
                    _make_request({}, {"X-Gitlab-Token": "wrong"}),
                    trigger,
                    {},
                )

    def test_push_event_filtering_and_outputs(self):
        config = validate_push_config(
            None,
            {
                "repository_id": 42,
                "branch_patterns": ["main", "release/*"],
                "path_include_patterns": ["Assets/**"],
                "ignore_skip_ci": True,
            },
        )
        base_payload = {
            "object_kind": "push",
            "ref": "refs/heads/release/1.2",
            "before": "1111111111111111111111111111111111111111",
            "after": "abcdef1234567890abcdef1234567890abcdef12",
            "user_name": "Alice",
            "user_username": "alice",
            "user_email": "alice@example.com",
            "project": {
                "id": 42,
                "name": "game-client",
                "path_with_namespace": "core/game-client",
                "git_http_url": "https://gitlab.example.com/core/game-client.git",
            },
            "commits": [
                {
                    "message": "feat: update player controller",
                    "added": ["Assets/Scripts/Player.cs"],
                    "modified": [],
                    "removed": [],
                    "url": "https://gitlab.example.com/core/game-client/-/commit/abcdef12",
                }
            ],
            "total_commits_count": 1,
        }

        matched = evaluate_push_webhook(_make_request(base_payload), None, config)
        self.assertTrue(matched["matched"])
        self.assertEqual(matched["outputs"]["branch"], "release/1.2")
        self.assertEqual(matched["outputs"]["commit_short_sha"], "abcdef12")
        self.assertEqual(matched["outputs"]["changed_files"], ["Assets/Scripts/Player.cs"])

        wrong_branch = {**base_payload, "ref": "refs/heads/feat/test"}
        self.assertFalse(evaluate_push_webhook(_make_request(wrong_branch), None, config)["matched"])

        skip_ci_payload = {
            **base_payload,
            "commits": [{**base_payload["commits"][0], "message": "docs: fix typo [skip ci]"}],
        }
        self.assertFalse(evaluate_push_webhook(_make_request(skip_ci_payload), None, config)["matched"])

        wrong_path_payload = {
            **base_payload,
            "commits": [{**base_payload["commits"][0], "added": ["README.md"]}],
        }
        self.assertFalse(evaluate_push_webhook(_make_request(wrong_path_payload), None, config)["matched"])

    def test_merge_request_filtering_and_outputs(self):
        config = validate_merge_request_config(
            None,
            {
                "actions": ["open", "update"],
                "target_branch_patterns": ["main"],
                "skip_draft": True,
                "only_code_changes_on_update": True,
            },
        )
        payload = {
            "object_kind": "merge_request",
            "user": {"name": "Bob", "username": "bob"},
            "project": {"id": 42, "name": "game-client", "path_with_namespace": "core/game-client"},
            "object_attributes": {
                "id": 999,
                "iid": 15,
                "action": "update",
                "state": "opened",
                "title": "Fix combat sync",
                "source_branch": "fix/combat",
                "target_branch": "main",
                "draft": False,
                "oldrev": "111111",
                "last_commit": {"id": "222222"},
                "url": "https://gitlab.example.com/core/game-client/-/merge_requests/15",
            },
            "labels": [{"title": "urgent"}],
        }

        matched = evaluate_merge_request_webhook(_make_request(payload), None, config)
        self.assertTrue(matched["matched"])
        self.assertEqual(matched["outputs"]["mr_iid"], 15)
        self.assertEqual(matched["outputs"]["source_branch"], "fix/combat")

        no_code_update = {
            **payload,
            "object_attributes": {**payload["object_attributes"], "oldrev": ""},
        }
        self.assertFalse(evaluate_merge_request_webhook(_make_request(no_code_update), None, config)["matched"])

        draft_mr = {
            **payload,
            "object_attributes": {**payload["object_attributes"], "draft": True},
        }
        self.assertFalse(evaluate_merge_request_webhook(_make_request(draft_mr), None, config)["matched"])

    def test_tag_pipeline_and_release_events(self):
        tag_config = validate_tag_push_config(None, {"tag_patterns": ["v*"]})
        tag_result = evaluate_tag_push_webhook(
            _make_request(
                {
                    "object_kind": "tag_push",
                    "ref": "refs/tags/v1.5.0",
                    "after": "1234567890abcdef",
                    "project": {"id": 42, "name": "repo"},
                }
            ),
            None,
            tag_config,
        )
        self.assertTrue(tag_result["matched"])
        self.assertEqual(tag_result["outputs"]["tag_name"], "v1.5.0")

        pipeline_config = validate_pipeline_config(None, {"statuses": ["success"], "ref_patterns": ["main"]})
        pipeline_result = evaluate_pipeline_webhook(
            _make_request(
                {
                    "object_kind": "pipeline",
                    "object_attributes": {
                        "id": 777,
                        "status": "success",
                        "ref": "main",
                        "sha": "abc123",
                        "source": "push",
                        "duration": 120,
                    },
                    "project": {"id": 42, "name": "repo"},
                }
            ),
            None,
            pipeline_config,
        )
        self.assertTrue(pipeline_result["matched"])
        self.assertEqual(pipeline_result["outputs"]["pipeline_id"], 777)

        release_config = validate_release_config(None, {"actions": ["create"], "tag_patterns": ["v*"]})
        release_result = evaluate_release_webhook(
            _make_request(
                {
                    "object_kind": "release",
                    "action": "create",
                    "name": "v1.5.0",
                    "tag": "v1.5.0",
                    "commit": {"id": "deadbeef"},
                    "project": {"id": 42, "name": "repo"},
                }
            ),
            None,
            release_config,
        )
        self.assertTrue(release_result["matched"])
        self.assertEqual(release_result["outputs"]["release_name"], "v1.5.0")

    def test_sync_and_cleanup_gitlab_project_hook(self):
        workflow = SimpleNamespace(project=SimpleNamespace(id=1))
        trigger = SimpleNamespace(
            trigger_type="gitlab.push",
            config={"repository_id": 42, "enable_ssl_verification": True},
            external_state={},
            secret_encrypted="enc",
        )
        post_response = MagicMock(status_code=201)
        post_response.json.return_value = {"id": 819}
        delete_response = MagicMock(status_code=204)

        with (
            patch(
                "tasknexus_gitlab.webhooks.get_gitlab_project_credentials",
                return_value={"base_url": "https://gitlab.example.com", "access_token": "glpat-api"},
            ),
            patch("tasknexus_gitlab.webhooks.resolve_trigger_secret", return_value="secret-xyz"),
            patch("tasknexus_gitlab.webhooks.requests.post", return_value=post_response) as mock_post,
            patch("tasknexus_gitlab.webhooks.requests.delete", return_value=delete_response) as mock_delete,
        ):
            state = sync_gitlab_project_hook(
                workflow,
                trigger,
                "https://tasknexus.example.com/api/workflows/triggers/tok/webhook/",
            )
            self.assertEqual(state["hook_id"], 819)
            self.assertEqual(state["repository_id"], 42)
            mock_post.assert_called_once()
            self.assertTrue(mock_post.call_args.kwargs["json"]["push_events"])
            self.assertFalse(mock_post.call_args.kwargs["json"]["merge_requests_events"])

            trigger.external_state = state
            cleanup_gitlab_project_hook(workflow, trigger)
            mock_delete.assert_called_once()
