# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What mcp_calls says of each answer. The boot test runs it against a real gateway."""

from __future__ import annotations

import json

import pytest
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_calls

PRIVATE = "somebody's data"
LISTED = {"result": {"tools": [{"name": "mail-search"}, {"name": "mail-read"}]}}
FOUND = {"result": {"structuredContent": {"threads": [PRIVATE, PRIVATE]}}}
CALL = {"name": "mail", "tool": "search", "arguments": {"q": "x"}, "count": "threads"}
LISTS = "mail lists 2 tools: read, search"


def reply(message, status=200):
    return {"status": status, "content": "event: message\ndata: %s" % json.dumps(message)}


class Gateway:
    def __init__(self, listed, called=None):
        self.listed, self.called, self.asked = listed, called, None

    def tools_list(self, server, key):
        return self.listed

    def tools_call(self, *asked):
        self.asked = asked
        return self.called


def test_a_server_without_a_named_tool_is_only_listed():
    gateway = Gateway(reply(LISTED))
    assert mcp_calls.judge(gateway, "sk-x", {"name": "mail"}) == (True, LISTS)
    assert gateway.asked is None


def test_the_named_tool_is_called_and_its_entries_are_counted():
    gateway = Gateway(reply(LISTED), reply(FOUND))
    good, said = mcp_calls.judge(gateway, "sk-x", CALL)
    assert (good, said) == (True, LISTS + ". search answers, with 2 threads")
    assert gateway.asked == ("mail", "sk-x", "search", {"q": "x"})


@pytest.mark.parametrize(
    "listed, called, problem",
    [
        (reply({"result": {"tools": []}}), None, "mail lists no tool (HTTP 200)"),
        (reply({}, 401), None, "mail lists no tool (HTTP 401)"),
        ({"status": None, "content": ""}, None, "mail lists no tool (no answer)"),
        (
            reply(LISTED),
            reply({"result": {"isError": True, "content": [PRIVATE]}}),
            LISTS + ". search answers with an error of its own",
        ),
        (
            reply(LISTED),
            reply({"error": {"code": -32001, "message": PRIVATE}}),
            LISTS + ". search does not answer (HTTP 200, MCP error -32001)",
        ),
        (
            reply(LISTED),
            reply({"result": {"content": [PRIVATE]}}),
            LISTS + ". search answers without the list threads",
        ),
    ],
)
def test_what_is_wrong_is_said_without_the_answer(listed, called, problem):
    assert mcp_calls.judge(Gateway(listed, called), "sk-x", CALL) == (False, problem)
