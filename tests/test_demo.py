"""The public demo (webapp/demo) is made from the real app, so the two must change together."""

import unittest

import fake_aws  # noqa: F401  (finds the tools folder)
import build_demo


class Demo(unittest.TestCase):
    def test_it_was_built_from_the_app_as_it_is_now(self):
        self.assertTrue(build_demo.DEMO.read_text(encoding="utf-8") == build_demo.build(),
                        "The app or the cloud code has changed. Run:  python tools/build_demo.py")

    def test_the_browser_lets_it_send_nothing(self):
        page = build_demo.DEMO.read_text(encoding="utf-8")
        rules = page.split('http-equiv="Content-Security-Policy" content="')[1].split('"')[0]
        self.assertTrue(rules.startswith("default-src 'none';"))
        self.assertNotIn("connect-src", rules)


if __name__ == "__main__":
    unittest.main()
