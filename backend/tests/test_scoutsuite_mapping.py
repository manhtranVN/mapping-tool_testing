import json
import os
import sys
import unittest


BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.parsers.json_parser import parse_scoutsuite_json
from app.parsers.mapping_catalog import (
    get_mapping_catalog_stats,
    get_mapping_check_id,
    resolve_mapping_row,
)


class ScoutSuiteMappingTests(unittest.TestCase):
    def assert_mapping(self, runtime_id, expected_id, finding=None):
        row = resolve_mapping_row("scoutsuite", runtime_id, finding)
        self.assertIsNotNone(row)
        self.assertEqual(expected_id, get_mapping_check_id(row))

    def test_catalog_contains_csv_and_parameterized_definitions(self):
        stats = get_mapping_catalog_stats("scoutsuite")
        self.assertEqual(147, stats["mapping_rows"])
        self.assertEqual(147, stats["definitions"])
        self.assertGreater(stats["parameterized_definitions"], 0)

    def test_exact_rule_wins_over_parameterized_rule(self):
        self.assert_mapping(
            "s3-bucket-world-policy-star",
            "s3-bucket-world-policy-star",
        )

    def test_parameterized_s3_action_resolves_from_key_template(self):
        for action in ("Delete", "Get", "List", "Put"):
            with self.subTest(action=action):
                self.assert_mapping(
                    f"s3-bucket-world-{action}-policy",
                    "s3-bucket-world-policy-arg",
                )

    def test_source_filename_suffix_is_not_required_in_runtime_id(self):
        for status in ("Active", "Inactive"):
            with self.subTest(status=status):
                self.assert_mapping(
                    f"iam-user-no-{status}-key-rotation",
                    "iam-user-no-key-rotation",
                )

    def test_finding_metadata_disambiguates_shared_key_templates(self):
        known_port = {
            "description": "Security Group Opens SSH Port to All",
            "path": (
                "ec2.regions.id.vpcs.id.security_groups.id.rules.id."
                "protocols.id.ports.id.cidrs.id.CIDR"
            ),
            "rationale": (
                "The security group was found to be exposing a well-known port "
                "to all source addresses. Well-known ports are commonly probed "
                "by automated scanning tools, and could be an indicator of "
                "sensitive services exposed to Internet. If such services need "
                "to be exposed, a restriction on the source address could help "
                "to reduce the attack surface of the infrastructure."
            ),
        }
        self.assert_mapping(
            "ec2-security-group-opens-SSH-port-to-all",
            "ec2-security-group-opens-known-port-to-all",
            known_port,
        )

        generic_port = dict(
            known_port,
            description="Security Group Opens TCP Port to All",
            rationale=(
                "The security group was found to be exposing a port to all "
                "source addresses. Ports are commonly probed by automated "
                "scanning tools, and could be an indicator of sensitive "
                "services exposed to Internet. If such services need to be "
                "exposed, a restriction on the source address could help to "
                "reduce the attack surface of the infrastructure."
            ),
        )
        self.assert_mapping(
            "ec2-security-group-opens-TCP-port-to-all",
            "ec2-security-group-opens-port-to-all",
            generic_port,
        )

    def test_ambiguous_template_is_not_guessed_without_metadata(self):
        row = resolve_mapping_row(
            "scoutsuite",
            "ec2-security-group-opens-SSH-port-to-all",
        )
        self.assertIsNone(row)

    def test_sample_report_maps_runtime_s3_ids(self):
        sample_path = os.path.abspath(
            os.path.join(BACKEND_DIR, "..", "sample", "Sample_output_ScoutSuite.json")
        )
        with open(sample_path, "r", encoding="utf-8-sig") as f:
            parsed = parse_scoutsuite_json(json.load(f))

        get_findings = [
            item
            for item in parsed
            if item["check_id"] == "s3-bucket-world-Get-policy"
        ]
        self.assertTrue(get_findings)
        self.assertTrue(
            all(item["threat_mapping_source"] == "csv" for item in get_findings)
        )

        star_findings = [
            item
            for item in parsed
            if item["check_id"] == "s3-bucket-world-policy-star"
        ]
        self.assertTrue(star_findings)
        self.assertTrue(all(7 in item["threat_ids"] for item in star_findings))


if __name__ == "__main__":
    unittest.main()
