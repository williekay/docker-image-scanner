"""New rules, service, storage, config, API, and CLI tests."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from docker_image_scanner import scan
from docker_image_scanner.api import handle_request
from docker_image_scanner.cli import main
from docker_image_scanner.config import AppConfig, load_config
from docker_image_scanner.errors import ConfigError, NotFoundError, ValidationError
from docker_image_scanner.report import render_sarif
from docker_image_scanner.scanner import RULES, ScanConfig
from docker_image_scanner.service import ScanService, compare_reports, rule_catalog
from docker_image_scanner.storage import ScanRepository

GOOD = """FROM python:3.12-slim
WORKDIR /app
COPY . /app
USER 10001
EXPOSE 8080
HEALTHCHECK CMD python -c "pass"
CMD ["python", "main.py"]
"""
BAD = "FROM python:latest\nCMD python main.py\n"


def codes(text, manifest=None, **kwargs):
    return scan(text, manifest, **kwargs).codes()


class NewRuleTests(unittest.TestCase):
    def test_good_still_scores_100(self):
        report = scan(GOOD)
        self.assertEqual((report.score, report.findings), (100, []))

    def test_secret_in_arg(self):
        self.assertIn("secret-in-arg",
                      codes(GOOD + "ARG API_TOKEN=abc123literal\n"))
        self.assertNotIn("secret-in-arg",
                         codes(GOOD + "ARG API_TOKEN=${API_TOKEN}\n"))

    def test_shell_form_and_no_command(self):
        self.assertIn("shell-form-command", codes(BAD))
        self.assertIn("no-command", codes(GOOD.replace('CMD ["python", "main.py"]\n', "")))

    def test_healthcheck_none(self):
        text = GOOD.replace('HEALTHCHECK CMD python -c "pass"', "HEALTHCHECK NONE")
        self.assertIn("healthcheck-disabled", codes(text))

    def test_expose_validation(self):
        self.assertIn("invalid-expose-port",
                      codes(GOOD.replace("EXPOSE 8080", "EXPOSE 99999")))
        self.assertIn("privileged-port-nonroot",
                      codes(GOOD.replace("EXPOSE 8080", "EXPOSE 80")))

    def test_chmod_and_sudo(self):
        self.assertIn("chmod-777", codes(GOOD + "RUN chmod -R 777 /app\n"))
        self.assertIn("sudo-in-image",
                      codes(GOOD + "RUN apt-get install -y sudo && rm -rf /var/lib/apt/lists/*\n"))

    def test_package_cache_rules(self):
        self.assertIn("apt-cache-not-cleaned",
                      codes(GOOD + "RUN apt-get update && apt-get install -y curl\n"))
        self.assertNotIn("apt-cache-not-cleaned", codes(
            GOOD + "RUN apt-get install -y curl && rm -rf /var/lib/apt/lists/*\n"))
        self.assertIn("pip-cache-not-disabled",
                      codes(GOOD + "RUN pip install requests\n"))
        self.assertNotIn("pip-cache-not-disabled",
                         codes(GOOD + "RUN pip install --no-cache-dir requests\n"))

    def test_download_without_checksum(self):
        self.assertIn("download-without-checksum", codes(
            GOOD + "RUN curl -fsSL -o /tmp/tool.tgz https://example.invalid/tool.tgz\n"))
        self.assertNotIn("download-without-checksum", codes(
            GOOD + "RUN curl -fsSL -o /tmp/tool.tgz https://example.invalid/tool.tgz "
                   "&& echo 'abc  /tmp/tool.tgz' | sha256sum -c -\n"))

    def test_add_instead_of_copy_but_tarball_ok(self):
        self.assertIn("add-instead-of-copy", codes(GOOD + "ADD app.py /app/\n"))
        self.assertNotIn("add-instead-of-copy",
                         codes(GOOD + "ADD bundle.tar.gz /app/\n"))

    def test_build_tools_final_stage_only(self):
        self.assertIn("build-tools-in-final-stage", codes(
            GOOD + "RUN apt-get install -y gcc && rm -rf /var/lib/apt/lists/*\n"))
        multistage = ("FROM python:3.12 AS build\n"
                      "RUN apt-get install -y gcc && rm -rf /var/lib/apt/lists/*\n"
                      + GOOD)
        self.assertNotIn("build-tools-in-final-stage", codes(multistage))

    def test_manifest_rules(self):
        manifest = {"image": "app:latest", "layers": [
            {"digest": "sha256:same", "size_bytes": 600 * 1024 * 1024},
            {"digest": "sha256:same", "size_bytes": 600 * 1024 * 1024}]}
        found = codes(GOOD, manifest)
        self.assertIn("manifest-latest-tag", found)
        self.assertIn("duplicate-layer", found)
        self.assertIn("image-too-large", found)

    def test_disabled_rules_and_unknown_rule(self):
        config = ScanConfig(disabled_rules=frozenset({"unpinned-base-image"}))
        self.assertNotIn("unpinned-base-image", codes(BAD, config=config))
        with self.assertRaises(ConfigError):
            scan(GOOD, config=ScanConfig(disabled_rules=frozenset({"nope"})))

    def test_every_finding_has_remediation(self):
        report = scan(BAD, {"image": "app:latest", "layers": []})
        self.assertTrue(all(f.remediation for f in report.findings))
        self.assertTrue(set(report.codes()) <= set(RULES))

    def test_sarif_shape(self):
        payload = json.loads(render_sarif(scan(BAD), source="Dockerfile"))
        self.assertEqual(payload["version"], "2.1.0")
        results = payload["runs"][0]["results"]
        self.assertTrue(results)
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], "Dockerfile")


class ConfigTests(unittest.TestCase):
    def test_policy_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(
                {"min_score": 80, "fail_on": "high",
                 "disabled_rules": ["no-expose"]}))
            config = load_config(env={}, config_file=path)
            self.assertEqual(config.min_score, 80)
            self.assertEqual(config.fail_on, "high")
            self.assertIn("no-expose", config.scan.disabled_rules)

    def test_env_disabled_rules_and_validation(self):
        config = load_config(env={"SCANNER_DISABLED_RULES": "no-expose, no-command"})
        self.assertEqual(len(config.scan.disabled_rules), 2)
        with self.assertRaises(ConfigError):
            load_config(env={"SCANNER_FAIL_ON": "catastrophic"})
        with self.assertRaises(ConfigError):
            load_config(env={"SCANNER_DISABLED_RULES": "not-a-rule"})


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.repo = ScanRepository(":memory:")
        self.service = ScanService(AppConfig(min_score=80, fail_on="high"),
                                   self.repo)

    def test_scan_persists_and_policy_fails_bad(self):
        payload = self.service.scan_text(BAD, source="test-bad")
        self.assertFalse(payload["policy"]["passed"])
        self.assertIsNotNone(payload["scan_id"])
        self.assertEqual(self.repo.metrics()["scans"], 1)

    def test_good_passes_policy(self):
        payload = self.service.scan_text(GOOD, source="test-good")
        self.assertTrue(payload["policy"]["passed"])
        self.assertEqual(payload["score"], 100)

    def test_empty_dockerfile_rejected(self):
        with self.assertRaises(ValidationError):
            self.service.scan_text("   ")

    def test_invalid_manifest_rejected(self):
        with self.assertRaises(ValidationError):
            self.service.scan_text(GOOD, manifest="{not json")

    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(GOOD)
            (root / "sub").mkdir()
            (root / "sub" / "api.dockerfile").write_text(BAD)
            (root / "README.md").write_text("ignore me")
            results = self.service.scan_directory(root)
            self.assertEqual(len(results), 2)
            self.assertEqual({r["score"] for r in results}, {100, scan(BAD).score})

    def test_compare_reports(self):
        diff = compare_reports(scan(BAD), scan(GOOD))
        self.assertGreater(diff["score_delta"], 0)
        self.assertIn("unpinned-base-image", diff["fixed_findings"])
        self.assertFalse(diff["regressed"])

    def test_rule_catalog_complete(self):
        catalog = rule_catalog()
        self.assertEqual(len(catalog), len(RULES))
        self.assertTrue(all(r["remediation"] for r in catalog))


class StorageTests(unittest.TestCase):
    def test_history_filter_pagination_not_found(self):
        repo = ScanRepository(":memory:")
        service = ScanService(AppConfig(), repo)
        service.scan_text(GOOD, source="a")
        service.scan_text(BAD, source="b")
        self.assertEqual(repo.list_scans(source="a")["total"], 1)
        self.assertEqual(repo.list_scans(min_score=90)["total"], 1)
        self.assertEqual(repo.latest_for_source("b")["source"], "b")
        with self.assertRaises(NotFoundError):
            repo.get_scan(9999)
        with self.assertRaises(ValidationError):
            repo.list_scans(page=0)
        metrics = repo.metrics()
        self.assertEqual(metrics["scans"], 2)
        self.assertIn("A", metrics["scans_by_grade"])


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.repo = ScanRepository(":memory:")
        self.service = ScanService(AppConfig(), self.repo)

    def call(self, method, path, query=None, body=None):
        return handle_request(self.service, self.repo, method, path, query, body)

    def test_health_rules_metrics(self):
        self.assertEqual(self.call("GET", "/health")[0], 200)
        self.assertEqual(len(self.call("GET", "/rules")[1]["rules"]), len(RULES))
        self.assertEqual(self.call("GET", "/metrics")[1]["scans"], 0)

    def test_scan_then_history(self):
        status, payload = self.call(
            "POST", "/scan", body={"dockerfile": BAD, "source": "api-test"})
        self.assertEqual(status, 201)
        self.assertLess(payload["score"], 100)
        status, page = self.call("GET", "/scans", {"source": ["api-test"]})
        self.assertEqual(page["total"], 1)
        status, one = self.call("GET", f"/scans/{payload['scan_id']}")
        self.assertEqual(one["score"], payload["score"])

    def test_validation_and_routes(self):
        self.assertEqual(self.call("POST", "/scan", body={})[0], 400)
        self.assertEqual(self.call("GET", "/nope")[0], 404)
        self.assertEqual(self.call("DELETE", "/scans")[0], 405)
        self.assertEqual(self.call("GET", "/scans/9999")[0], 404)


class CliTests(unittest.TestCase):
    def test_seed_history_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "scans.db")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["seed", "--db", db]), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["seeded"], "synthetic")
            self.assertEqual(payload["good_score"], 100)
            self.assertLess(payload["bad_score"], 20)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["history", "--db", db]), 0)
            self.assertEqual(json.loads(out.getvalue())["total"], 2)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["rules"]), 0)
            self.assertEqual(len(json.loads(out.getvalue())["rules"]), len(RULES))

    def test_scan_subcommand_policy_gate_and_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(BAD)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["scan", str(path), "--min-score", "80"])
            self.assertEqual(code, 1)
            self.assertIn("policy: FAIL", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                main(["scan", str(path), "--format", "sarif"])
            self.assertEqual(json.loads(out.getvalue())["version"], "2.1.0")

    def test_scan_dir_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Dockerfile").write_text(GOOD)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["scan-dir", tmp]), 0)
            self.assertIn("100/100", out.getvalue())

    def test_missing_file_exit_2(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["scan", "/nonexistent/Dockerfile"]), 2)


if __name__ == "__main__":
    unittest.main()
