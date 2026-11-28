import base64
import json
import os
import unittest
from unittest.mock import patch

# Exercise the same stateless role mode as the Vercel entrypoint. Never send
# test announcements to the team's actual webhook inboxes.
os.environ["GRADIO_ANALYTICS_ENABLED"] = "False"
os.environ["QFF_REMOTE"] = "1"
os.environ["QFF_ROLE"] = "all"

import main
from shor_demo import (
    BASE, DEFAULT_ALTERED, DEFAULT_ORIGINAL, MAX_MESSAGE_BYTES, MODULUS,
    factors_from_counts, format_result, run_experiment,
    simulate_order_finding, toy_digest, validate_inputs,
)


class ShorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_experiment(
            DEFAULT_ORIGINAL, DEFAULT_ALTERED, 2026,
            main.make_keys, main.sign_text, main.verify_text,
        )

    def test_measured_period_yields_key_and_forgery(self):
        result = self.result
        recovered = result["recovered"]
        self.assertEqual(sum(result["counts"].values()), 1024)
        self.assertIn(f"{recovered['measured_y']:08b}", result["counts"])
        self.assertEqual(recovered["period"], 10)
        self.assertEqual(pow(BASE, recovered["period"], MODULUS), 1)
        self.assertEqual((recovered["p"], recovered["q"]), (3, 11))
        self.assertEqual(result["recovered_d"], 7)
        self.assertEqual(pow(result["forged_signature"], 3, 33), toy_digest(DEFAULT_ALTERED))
        self.assertEqual(
            [row[2] for row in result["rows"]],
            ["ACCEPTED", "REJECTED", "ACCEPTED", "ACCEPTED", "REJECTED"],
        )

    def test_zero_measurements_do_not_invent_factors(self):
        self.assertIsNone(factors_from_counts({"00000000": 1024}))

    def test_trivial_square_root_produces_no_factors(self):
        # Base 2 has an even period but 2^(10/2) == -1 mod 33.
        counts, recovered, _ = simulate_order_finding(seed=2026, base=2)
        self.assertEqual(sum(counts.values()), 1024)
        self.assertIsNone(recovered)

    def test_failed_measurements_do_not_trigger_forgery(self):
        with patch("shor_demo.simulate_order_finding", return_value=({"00000000": 1024}, None, [5]*8)):
            result = run_experiment(DEFAULT_ORIGINAL, DEFAULT_ALTERED, 1, main.make_keys, main.sign_text, main.verify_text)
        self.assertIsNone(result["forged_signature"])
        self.assertEqual(result["rows"][2][2], "NOT ATTEMPTED")

    def test_equal_messages_and_tiny_encoding_collision(self):
        with self.assertRaisesRegex(ValueError, "Change the attacker"):
            validate_inputs("same", "same", 2026)
        colliding = next(
            f"different message {i}" for i in range(1000)
            if toy_digest(f"different message {i}") == toy_digest(DEFAULT_ORIGINAL)
        )
        with self.assertRaisesRegex(ValueError, "collide"):
            validate_inputs(DEFAULT_ORIGINAL, colliding, 2026)

    def test_request_bounds(self):
        for seed in (-1, 1000001, 1.5, float("nan"), float("inf"), True, None):
            with self.subTest(seed=seed), self.assertRaises(ValueError):
                validate_inputs(DEFAULT_ORIGINAL, DEFAULT_ALTERED, seed)
        for text in ("", " ", "x" * (MAX_MESSAGE_BYTES + 1), "🔐" * 2000, None):
            with self.subTest(text=str(text)[:10]), self.assertRaises(ValueError):
                validate_inputs(text, DEFAULT_ALTERED, 2026)

    def test_evidence_images_are_inline_not_temp_files(self):
        output = format_result(self.result)
        for svg in output[3:]:
            self.assertIn("<svg", svg)
            self.assertIn('role="img"', svg)
            self.assertNotIn("<script", svg)
            self.assertNotIn("/file=", svg)


class ExistingDemoTests(unittest.TestCase):
    def test_local_original_tamper_restore_and_wrong_key(self):
        sent = main.teacher_send("Announcement · Београд 🔐", None)
        state = sent[0]
        original = state["original"]
        forwarded = main.attacker_forward(original, state)[0]
        self.assertEqual(main.student_check(forwarded)[1], original)
        changed = main.attacker_add_link(original, state)
        forwarded = main.attacker_forward(changed, state)[0]
        self.assertIn("REJECTED", main.student_check(forwarded)[0])
        self.assertEqual(main.student_check(forwarded)[1], "")
        restored = main.attacker_forward(main.attacker_restore(state), state)[0]
        self.assertIn("ACCEPTED", main.student_check(restored)[0])
        self.assertIn("REJECTED", main.student_wrong_key(restored)[0])

    def test_remote_original_and_changed_envelope(self):
        with patch.object(main, "post_envelope") as post:
            main.teacher_send_remote(DEFAULT_ORIGINAL)
        args = post.call_args.args
        envelope = {"text": args[1], "signature": args[2]}
        self.assertIn("ACCEPTED", main.student_check_remote(json.dumps(envelope))[0])
        envelope["text"] = DEFAULT_ALTERED
        self.assertIn("REJECTED", main.student_check_remote(json.dumps(envelope))[0])
        envelope["text"] = DEFAULT_ORIGINAL
        self.assertIn("REJECTED", main.student_wrong_key_remote(json.dumps(envelope))[0])
        envelope["signature"] = base64.b64encode(b"broken").decode()
        self.assertIn("REJECTED", main.student_check_remote(json.dumps(envelope))[0])


class WebTests(unittest.TestCase):
    def test_vercel_entrypoint_and_stateless_http_request(self):
        from fastapi.testclient import TestClient
        from vercel_app import app
        with TestClient(app) as client:
            response = client.get("/config")
            self.assertEqual(response.status_code, 200)
            config = response.json()
            tabs = [c["props"]["id"] for c in config["components"] if c["type"] == "tabitem"]
            self.assertEqual(tabs, ["professor", "attacker", "student", "shor"])
            event = next(d for d in config["dependencies"] if d.get("api_name") == "shor_demo")
            self.assertFalse(event["queue"])
            with patch.object(main, "post_envelope") as post, patch.object(main, "fetch_envelopes") as fetch:
                response = client.post(
                    "/gradio_api/run/shor_demo",
                    json={"data": [DEFAULT_ORIGINAL, DEFAULT_ALTERED, 7]},
                )
                post.assert_not_called()
                fetch.assert_not_called()
            self.assertEqual(response.status_code, 200, response.text)
            result = response.json()["data"]
            self.assertEqual(len(result), 5)
            self.assertEqual(result[1]["data"][2][2], "ACCEPTED")
            self.assertLess(len(response.content), 200_000)
            self.assertIn("<svg", result[3])
            bad = client.post("/gradio_api/run/shor_demo", json={"data": ["same", "same", 2026]})
            self.assertNotEqual(bad.status_code, 200)


if __name__ == "__main__":
    unittest.main()
