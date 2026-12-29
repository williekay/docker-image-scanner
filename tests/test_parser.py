import unittest
from docker_image_scanner.parser import parse_dockerfile, parse_image_ref

class ParserTests(unittest.TestCase):
    def test_continuation_and_comments(self):
        ins = parse_dockerfile("# comment\nFROM python:3.12\nRUN echo a \\\n    && echo b\n")
        self.assertEqual([i.name for i in ins], ["FROM", "RUN"])
        self.assertIn("echo b", ins[1].args)
        self.assertEqual(ins[1].line, 3)

    def test_env_key_value_and_legacy(self):
        ins = parse_dockerfile('ENV A=1 B="two words"\nENV LEGACY some value\n')
        self.assertEqual(ins[0].env, {"A": "1", "B": "two words"})
        self.assertEqual(ins[1].env, {"LEGACY": "some value"})

    def test_image_ref_tag_and_registry_port(self):
        self.assertEqual(parse_image_ref("python"), ("python", None, None))
        self.assertEqual(parse_image_ref("python:3.12"), ("python", "3.12", None))
        self.assertEqual(parse_image_ref("localhost:5000/app"),
                         ("localhost:5000/app", None, None))
        img, tag, digest = parse_image_ref("app:1.0@sha256:abc")
        self.assertEqual((img, tag, digest), ("app", "1.0", "sha256:abc"))

if __name__ == "__main__":
    unittest.main()
