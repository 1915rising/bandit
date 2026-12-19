#
# SPDX-License-Identifier: Apache-2.0
import testtools

from bandit.plugins import asserts


class FakeContext:
    def __init__(self, filename):
        self.filename = filename


class AssertUsedSkipsTests(testtools.TestCase):
    def test_skip_without_dot_slash_matches_dotted_filename(self):
        # bandit -r . reports filenames with a leading ./
        context = FakeContext("./src/tests/my_test.py")
        config = {"skips": ["src/tests/*_test.py"]}
        self.assertIsNone(asserts.assert_used(context, config))

    def test_skip_with_dot_slash_matches_plain_filename(self):
        context = FakeContext("src/tests/my_test.py")
        config = {"skips": ["./src/tests/*_test.py"]}
        self.assertIsNone(asserts.assert_used(context, config))

    def test_skip_with_dot_slash_matches_dotted_filename(self):
        context = FakeContext("./src/tests/my_test.py")
        config = {"skips": ["./src/tests/*_test.py"]}
        self.assertIsNone(asserts.assert_used(context, config))

    def test_non_matching_file_still_flagged(self):
        context = FakeContext("./src/app.py")
        config = {"skips": ["src/tests/*_test.py"]}
        self.assertIsNotNone(asserts.assert_used(context, config))
