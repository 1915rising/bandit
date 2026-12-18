#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
from unittest import mock

import testtools

from bandit.core import blacklisting


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def _blacklist_issue(self, code, check):
        context = mock.Mock()
        context.node = ast.parse(code).body[0]
        config = {"Import": [check], "ImportFrom": [check], "Call": []}
        return blacklisting.blacklist(context, config)

    def test_blacklist_import_uses_matched_qualname(self):
        # #1496: the message names the matched qualname, not the
        # name as written in the import statement.
        check = {
            "id": "B403",
            "level": "MEDIUM",
            "message": "associated with {name} module.",
            "qualnames": ["pickle"],
        }
        issue = self._blacklist_issue("from pickle import loads as lp", check)
        self.assertEqual("associated with pickle module.", issue.text)
        self.assertEqual("pickle", issue.ident)

        check = {
            "id": "B406",
            "level": "MEDIUM",
            "message": "Using {name} to parse untrusted XML data.",
            "qualnames": ["xml.sax"],
        }
        issue = self._blacklist_issue("from xml import sax", check)
        self.assertEqual("Using xml.sax to parse untrusted XML data.", issue.text)

        issue = self._blacklist_issue(
            "import xml.sax.expatreader as bad", check
        )
        self.assertEqual("Using xml.sax to parse untrusted XML data.", issue.text)

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])
