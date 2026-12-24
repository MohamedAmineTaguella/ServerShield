"""Small project-specific lint pass for service source."""
import ast
import unittest
from pathlib import Path


class SourceTests(unittest.TestCase):
    def test_service_source(self) -> None:
        root = Path(__file__).resolve().parents[1] / "src"
        files = list(root.rglob("*.py"))
        self.assertTrue(files)
        for path in files:
            source = path.read_text("utf-8")
            tree = ast.parse(source, filename=str(path))
            for line in source.splitlines():
                self.assertEqual(line.rstrip(), line, str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.assertIsNotNone(node.returns, node.name)
                    for arg in node.args.args:
                        if arg.arg != "self":
                            self.assertIsNotNone(arg.annotation, node.name)
                if isinstance(node, ast.Call):
                    self.assertNotIn(ast.unparse(node.func),
                                     {"eval", "exec", "os.system", "os.popen"})
                    self.assertFalse(any(k.arg == "shell" for k in node.keywords))
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type)
