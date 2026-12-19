#
# SPDX-License-Identifier: Apache-2.0
import logging
import os

import fixtures
import testtools

from bandit.core import config as b_config
from bandit.core import manager as b_manager
from bandit.core import test_set as b_test_set


class _Collector(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class TesterNosecWarningTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        path = os.path.join(os.getcwd(), "bandit", "plugins")
        b_conf = b_config.BanditConfig()
        self.b_mgr = b_manager.BanditManager(b_conf, "file")
        self.b_mgr.b_conf._settings["plugins_dir"] = path
        self.b_mgr.b_ts = b_test_set.BanditTestSet(config=b_conf)
        self.collector = _Collector()
        tester_log = logging.getLogger("bandit.core.tester")
        tester_log.addHandler(self.collector)
        self.addCleanup(tester_log.removeHandler, self.collector)

    def _warnings_for(self, code):
        self.b_mgr.scores = []
        tmp = self.useFixture(fixtures.TempDir())
        fname = os.path.join(tmp.path, "sample.py")
        with open(fname, "w") as f:
            f.write(code)
        self.b_mgr.discover_files([fname], True)
        self.b_mgr.run_tests()
        msgs = self.collector.messages
        return [m for m in msgs if "nosec encountered" in m]

    def test_no_warning_when_other_call_on_line_uses_nosec(self):
        # #1041: shlex.split fails no B603, Popen on the same line does
        code = (
            "import shlex, subprocess\n"
            "subprocess.Popen(args=shlex.split('x'))  # nosec: B603\n"
        )
        self.assertEqual([], self._warnings_for(code))

    def test_no_warning_when_other_string_on_line_uses_nosec(self):
        # #1092: first string on the line is not a tmp dir, later ones are
        code = 'x = {"tmp_dirs": ["/tmp", "/var/tmp"]}  # nosec: B108\n'
        self.assertEqual([], self._warnings_for(code))

    def test_unused_nosec_warns_once(self):
        code = (
            "import shlex, subprocess\n"
            "subprocess.Popen(args=shlex.split('x'))  # nosec: B602\n"
        )
        self.assertEqual(1, len(self._warnings_for(code)))

    def test_unused_nosec_on_plain_line_still_warns(self):
        code = 'x = "hello"  # nosec: B108\n'
        self.assertEqual(1, len(self._warnings_for(code)))
