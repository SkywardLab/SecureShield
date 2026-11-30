import unittest
from pathlib import Path


class CIWorkflowTest(unittest.TestCase):
    def test_tests_workflow_runs_default_unittest_command(self):
        workflow = Path(".github/workflows/tests.yml")

        self.assertTrue(workflow.is_file())
        content = workflow.read_text(encoding="utf-8")
        self.assertIn("push:", content)
        self.assertIn("pull_request:", content)
        self.assertIn("ubuntu-latest", content)
        self.assertIn("python-version: \"3.11\"", content)
        self.assertIn("python3 -m unittest discover -s tests", content)


if __name__ == "__main__":
    unittest.main()
