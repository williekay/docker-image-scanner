import unittest
from docker_image_scanner import scan
from docker_image_scanner.report import render_text, render_json
from docker_image_scanner.cli import main
import tempfile, os

GOOD = """FROM python:3.12-slim
USER 10001
EXPOSE 8080
HEALTHCHECK CMD python -c "pass"
CMD ["python", "main.py"]
"""
def codes(report):
    return {f.code for f in report.findings}

class ScannerTests(unittest.TestCase):
    def test_good_dockerfile_scores_100(self):
        r = scan(GOOD)
        self.assertEqual(r.findings, [])
        self.assertEqual((r.score, r.grade), (100, "A"))

    def test_latest_and_missing_tag_flagged(self):
        self.assertIn("unpinned-base-image", codes(scan("FROM python:latest\n" + GOOD.split("\n",1)[1])))
        self.assertIn("unpinned-base-image", codes(scan("FROM python\n" + GOOD.split("\n",1)[1])))

    def test_digest_pin_passes_even_with_latest(self):
        r = scan("FROM python:latest@sha256:abc123\n" + GOOD.split("\n",1)[1])
        self.assertNotIn("unpinned-base-image", codes(r))

    def test_root_and_missing_user_flagged(self):
        self.assertIn("runs-as-root", codes(scan(GOOD.replace("USER 10001", "USER root"))))
        self.assertIn("runs-as-root", codes(scan(GOOD.replace("USER 10001\n", ""))))

    def test_secret_env_flagged_but_placeholder_not(self):
        bad = scan(GOOD + "ENV DB_PASSWORD=hunter2-demo\n")
        self.assertIn("secret-in-env", codes(bad))
        ok = scan(GOOD + "ENV DB_PASSWORD=${DB_PASSWORD}\n")
        self.assertNotIn("secret-in-env", codes(ok))

    def test_missing_healthcheck_flagged(self):
        r = scan(GOOD.replace('HEALTHCHECK CMD python -c "pass"\n', ""))
        self.assertIn("missing-healthcheck", codes(r))

    def test_large_layer_and_totals_from_manifest(self):
        manifest = {"image": "app:1", "layers": [
            {"digest": "sha256:a", "size_bytes": 200 * 1024 * 1024},
            {"digest": "sha256:b", "size_bytes": 1024}]}
        r = scan(GOOD, manifest)
        self.assertIn("large-layer", codes(r))
        self.assertEqual(r.layer_count, 2)
        self.assertEqual(r.total_bytes, 200 * 1024 * 1024 + 1024)

    def test_multistage_judges_final_stage_user(self):
        text = "FROM python:3.12 AS build\nUSER root\n" + GOOD
        self.assertNotIn("runs-as-root", codes(scan(text)))

    def test_pipe_to_shell_flagged(self):
        r = scan(GOOD + "RUN curl https://example.invalid/x.sh | bash\n")
        self.assertIn("pipe-to-shell", codes(r))

    def test_score_floor_and_reports(self):
        r = scan("FROM python:latest\nENV API_KEY=demo123\n")
        self.assertLess(r.score, 50)
        self.assertIn("secret-in-env", render_text(r))
        self.assertIn('"score"', render_json(r))

    def test_cli_exit_code_respects_min_score(self):
        with tempfile.NamedTemporaryFile("w", suffix=".dockerfile", delete=False) as f:
            f.write(GOOD); path = f.name
        try:
            self.assertEqual(main([path, "--min-score", "90"]), 0)
            self.assertEqual(main([path, "--min-score", "101"]), 1)
        finally:
            os.unlink(path)

if __name__ == "__main__":
    unittest.main()
