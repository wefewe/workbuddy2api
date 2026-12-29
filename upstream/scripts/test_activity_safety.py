"""Offline regression coverage for activity consent, account and request boundaries."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import task_common as tc
import task_runner as runner
import school_open_day_2026 as school


class ActivitySafetyTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        self.root = Path(enter(tempfile.TemporaryDirectory()))
        self.path = self.root / "workbuddy-sample.json"
        enter(mock.patch.object(tc, "AUTHS", str(self.root)))
        enter(mock.patch.dict(os.environ, {"WB_ACTIVITY_PROXY_REQUIRED": "0"}))
        enter(mock.patch.object(time, "sleep"))
        self.out = enter(contextlib.redirect_stdout(io.StringIO()))
        self.net = enter(mock.patch.object(urllib.request.OpenerDirector, "open",
                                           side_effect=AssertionError("unexpected outbound call")))
        self.opts = SimpleNamespace(yes=True, only_codes=None, only_claim=False, gap=1.0)
        self.fixture = {"auth": {"accessToken": "local-test-only", "realm": "cn"},
                        "account": {"uid": "sample", "nickname": "example"}}
        self.save()
        self.auth = tc.load_auth(self.path.name)
        self.stats = Counter()

    def save(self):
        self.path.write_text(json.dumps(self.fixture), encoding="utf-8")

    def test_first_buddy_never_accepts_agreement_or_runs_actions(self):
        self.assertEqual(runner.resolve_task_spec("first_buddy")["reason_kind"], "manual")
        with mock.patch.object(tc, "do_get") as read, mock.patch.object(tc, "do_post") as write:
            for only_claim in (False, True):
                self.opts.only_claim = only_claim
                self.opts.only_codes = ["first_buddy"]
                runner.process_account(self.auth, self.opts, self.stats)
                for state in ("not_accepted", "accepted", "completed", "claimed"):
                    runner.process_task(self.auth, "first_buddy", {"accept_status": state},
                                        self.opts, self.stats)
            with self.assertRaises(tc.TaskStopped):
                tc.claim_reward(self.auth, "first_buddy")
            with self.assertRaises(tc.TaskStopped):
                tc.accept_tasks(self.auth, ["chat_5", "first_buddy"])
            read.assert_not_called()
            write.assert_not_called()
        self.assertIn("官方服务", self.out.getvalue())
        self.net.assert_not_called()

    def test_conflicting_realms_expiry_and_skip_tasks_block_at_source(self):
        for change in ({"realm": "global"}, {"domain": "https://app.workbuddy.ai:443/"},
                       {"realm": "unknown"}, {"skip_tasks": True}):
            with self.subTest(change=change):
                self.path.write_text(json.dumps({**self.fixture, **change}), encoding="utf-8")
                with self.assertRaises(SystemExit):
                    tc.load_auth(self.path.name)
        for expiry in (int(time.time()) - 1, (int(time.time()) - 1) * 1000, "invalid", True):
            self.fixture["auth"]["expiresAt"] = expiry
            self.save()
            with self.assertRaises(SystemExit):
                tc.load_auth(self.path.name)
        self.net.assert_not_called()

    def test_cannot_select_another_file_by_ambiguous_prefix_or_disabled_alias(self):
        (self.root / "workbuddy-sample2.json").write_text(self.path.read_text(), encoding="utf-8")
        with self.assertRaises(SystemExit):
            tc.load_auth("sample")
        Path(str(self.path) + ".disabled").touch()
        with self.assertRaises(SystemExit):
            tc.load_auth(self.path.name)
        self.net.assert_not_called()

    def test_stale_credentials_are_never_replayed_after_wait(self):
        with tc.task_scope(self.auth):
            for change in ({"skip_tasks": True}, {"realm": "global"}, {"proxy": "__direct__"},
                           {"auth": {"accessToken": "new-example"}}, {"account": {"uid": "other"}}):
                with self.subTest(change=change):
                    self.path.write_text(json.dumps({**self.fixture, **change}), encoding="utf-8")
                    with self.assertRaises(tc.TaskStopped):
                        tc.do_get(self.auth, tc.CHAT_BASE, tc.PATH_LIST_TASKS)
                    with self.assertRaises(tc.TaskStopped):
                        school.fetch_school_tasks(self.auth["token"])
        self.net.assert_not_called()

    def test_required_proxy_never_uses_system_or_direct_fallback(self):
        self.fixture["proxy"] = "http://user:private-value@proxy.invalid"
        self.save()
        with self.assertRaises(SystemExit) as denied:
            tc.load_auth(self.path.name)
        self.assertNotIn("private-value", str(denied.exception))
        self.fixture.pop("proxy")
        self.save()
        with mock.patch.dict(os.environ, {"WB_ACTIVITY_PROXY_REQUIRED": "1"}):
            with self.assertRaises(SystemExit):
                tc.load_auth(self.path.name)
            self.fixture["proxy"] = "__direct__"
            self.save()
            self.assertTrue(tc.load_auth(self.path.name)["_direct"])
            tc._task_opener.cache_clear()
            with mock.patch.object(urllib.request, "getproxies") as env_proxy:
                opener = tc._task_opener(True)
            env_proxy.assert_not_called()
            self.assertFalse(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies
                                 for h in opener.handlers))
        self.net.assert_not_called()

    def test_no_foreign_host_http_or_redirect_for_authenticated_requests(self):
        for base in ("https://outside.invalid", "http://copilot.tencent.com"):
            with self.assertRaises(tc.TaskStopped):
                tc.do_get(self.auth, base, tc.PATH_LIST_TASKS)
        with self.assertRaises(tc.TaskStopped):
            tc.do_get(self.auth, tc.CHAT_BASE, "https://outside.invalid/")
        self.net.assert_not_called()
        for direct in (True, False):
            redirects = [h for h in tc._task_opener(direct).handlers
                         if isinstance(h, urllib.request.HTTPRedirectHandler)]
            self.assertEqual(len(redirects), 1)
            self.assertIsNone(redirects[0].redirect_request(None, None, 302, "", {},
                                                           "https://outside.invalid/"))

    def test_explicit_panel_direct_setting_ignores_os_proxy(self):
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.status = 200
        opener.open.return_value.__enter__.return_value.read.return_value = b'{"code":0,"data":{"tasks":[]}}'
        with mock.patch.object(tc, "_task_opener", return_value=opener) as factory:
            self.assertEqual(tc.list_tasks(self.auth), [])
            factory.assert_called_once_with(True)
            with mock.patch.dict(os.environ):
                os.environ.pop("WB_ACTIVITY_PROXY_REQUIRED")
                self.assertEqual(tc.list_tasks(self.auth), [])
                factory.assert_called_with(False)

    def test_conflicting_nested_errors_never_use_stale_success_data(self):
        for error in ({"code": "auth_rejected"}, {"externalRevocation": True},
                      {"code": "token_revoked"}, {"code": "rate_limited"}, {"code": 11140}):
            with self.subTest(error=error):
                auth = dict(self.auth)
                with self.assertRaises(tc.TaskStopped):
                    tc.stop_on_rejection(200, {"code": 0, "data": {"tasks": []}, "error": error}, auth)
                with self.assertRaises(tc.TaskStopped):
                    tc.list_tasks(auth)
        self.net.assert_not_called()

    def test_response_codes_are_plain_identifiers(self):
        self.assertTrue(tc.valid_task_code("Model_chat_GLM5.2"))
        for bad in ("../sample", "sample/other", "task?query", "task#fragment", "task\nextra", ""):
            with self.assertRaises(tc.TaskStopped):
                tc.claim_reward(self.auth, bad)
            with self.assertRaises(tc.TaskStopped):
                tc.accept_tasks(self.auth, [bad])
        self.net.assert_not_called()

    def test_refusal_stops_followup_even_when_handler_catches_error(self):
        with tc.task_scope(self.auth):
            for status in (302, 401, 403, 429, 503):
                with self.subTest(status=status):
                    self.auth.pop("_task_stopped", None)
                    self.net.reset_mock()
                    self.net.side_effect = urllib.error.HTTPError(
                        tc.CHAT_BASE, status, "private-error", {}, io.BytesIO(b"private-response"))
                    with self.assertRaises(tc.TaskStopped):
                        tc.list_tasks(self.auth)
                    with self.assertRaises(tc.TaskStopped):
                        school.fetch_school_tasks(self.auth["token"])
                    self.net.assert_called_once()
        self.assertNotIn("private", self.out.getvalue())

    def test_http_200_rejection_cannot_fall_through_to_next_task(self):
        self.net.side_effect = None
        self.net.return_value.__enter__.return_value.status = 200
        self.net.return_value.__enter__.return_value.read.return_value = b'{"code":12153,"msg":"private"}'
        with tc.task_scope(self.auth):
            with self.assertRaises(tc.TaskStopped):
                tc.list_tasks(self.auth)
            with self.assertRaises(tc.TaskStopped):
                tc.claim_reward(self.auth, "chat_5")
        self.net.assert_called_once()
        self.assertNotIn("private", self.out.getvalue())

    def test_bad_task_list_envelope_is_not_a_writable_task_list(self):
        task = {"task_code": "chat_5", "accept_status": "completed"}
        for reply in ({"code": False, "data": {"tasks": [task]}},
                      {"code": 429, "data": {"tasks": [task]}},
                      {"code": 0, "data": {"tasks": [task], "enabled": False}},
                      {"code": 0, "data": {"tasks": [task, task]}},
                      {"code": 0, "data": {"tasks": [None]}}, {"code": 0}):
            with mock.patch.object(tc, "do_get", return_value=(200, reply)):
                with self.assertRaises(RuntimeError):
                    tc.list_tasks(self.auth)
                with self.assertRaises(RuntimeError):
                    runner._mp_list_tasks(self.auth)
        self.net.assert_not_called()

    def test_locked_unknown_or_inconsistent_progress_is_not_completion(self):
        with mock.patch.object(runner, "claim_one") as claim, mock.patch.object(runner, "light_up") as action:
            for task in ({}, {"accept_status": "expired"}, {"accept_status": "claimed"},
                         {"accept_status": "completed", "locked": True},
                         {"accept_status": "completed", "in_period": "false"},
                         {"accept_status": "accepted", "progress": {"current": 5, "target": 5}},
                         {"accept_status": "accepted", "progress": {"current": 1, "target": -1}}):
                runner.process_task(self.auth, "chat_5", task, self.opts, self.stats)
            claim.assert_not_called()
            action.assert_not_called()
        self.net.assert_not_called()

    def test_claim_is_sent_once_and_only_when_completion_confirmed(self):
        self.opts.only_claim = True
        with mock.patch.object(tc, "do_post", return_value=(400, {"msg": "private"})) as post:
            for state in ("claimed", "accepted", "completed"):
                runner.process_task(self.auth, "chat_5", {"accept_status": state}, self.opts, self.stats)
            post.assert_called_once_with(self.auth, tc.CHAT_BASE, tc.PATH_CLAIM_REWARD + "/chat_5/claim",
                                         None, headers=None)
        self.assertEqual(self.stats["fail"], 1)
        self.assertNotIn("private", self.out.getvalue())
        self.assertEqual(self.stats["ok"], 0)

    def test_uncertain_acceptance_is_not_retried(self):
        with mock.patch.object(tc, "accept_tasks", return_value=(200, {"code": 0})) as accept:
            self.assertFalse(runner._accept_with_verify(self.auth, "chat_5", "uid"))
            accept.assert_called_once()
        self.net.assert_not_called()

    def test_unconfirmed_or_ended_school_period_never_permits_writes(self):
        for active in (None, "false", "true", 0, 1, False):
            reply = {"code": 0, "data": {"in_period": active, "chance": {"balance": 1},
                                          "tasks": [{"task_code": "task_x", "status": "pending"}]}}
            with mock.patch.object(school, "_request", return_value=(200, reply)) as request:
                school.run_account(self.auth, self.opts, self.stats)
                school.lottery_account(self.auth, self.opts, self.stats)
                self.assertEqual([call.args[1] for call in request.call_args_list], ["GET", "GET"])
        self.net.assert_not_called()

    def test_write_timeout_or_5xx_never_replayed(self):
        with mock.patch.object(school, "_request", side_effect=school.TransientError()) as write:
            with self.assertRaises(school.TransientError):
                school.post_viewed(self.auth["token"], "task_x")
            write.assert_called_once()
        with mock.patch.object(school, "_request", return_value=(500, {})) as write:
            with self.assertRaises(RuntimeError):
                school.post_claim(self.auth["token"], "task_x")
            write.assert_called_once()
        self.net.assert_not_called()

    def test_lottery_stops_on_missing_invalid_or_non_decreasing_receipt(self):
        for balance in (None, 1, 2, False, -1, "0"):
            result = {"code": 0, "data": {"prize_code": "example", "chance_balance": balance}}
            with mock.patch.object(school, "fetch_lottery_config",
                                   return_value=({"in_period": True}, {"balance": 1})), \
                    mock.patch.object(school, "post_lottery_draw", return_value=(200, result)) as draw:
                school.lottery_account(self.auth, self.opts, self.stats)
                draw.assert_called_once()
        self.net.assert_not_called()

    def test_command_line_token_cannot_bypass_account_safeguards(self):
        with mock.patch.object(sys, "argv", ["school.py", "--token", "private", "--run", "--yes"]), \
                contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit):
            school.main()
        self.assertNotIn("private", error.getvalue())
        self.net.assert_not_called()


if __name__ == "__main__":
    unittest.main()
