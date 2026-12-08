"""Checks the animation's trace reader against the actual C executable."""

import subprocess
import unittest

from trace_data import KEY, PLAINTEXT, ROOT, load_trace, parse_trace


class TraceDataTests(unittest.TestCase):
    def test_example_and_round_boundaries(self):
        trace = load_trace()
        self.assertEqual(trace.initial[0], ("54", "4f", "4e", "20"))
        self.assertEqual(trace.initial_key[0], ("54", "73", "20", "67"))
        self.assertEqual(trace.after_initial[0], ("00", "3c", "6e", "47"))
        self.assertEqual(trace.rounds[0].sub[0][0], "63")
        self.assertEqual(trace.rounds[0].mix[0][0], "ba")
        self.assertEqual(trace.rounds[0].output, trace.rounds[1].start)
        self.assertIsNone(trace.rounds[-1].mix)
        self.assertEqual(trace.ciphertext, "29c3505f571420f6402299b31a02d73a")

    def test_rejects_missing_or_inconsistent_output(self):
        text = subprocess.check_output(
            [str(ROOT / "build" / "aes_trace"), KEY.hex(), PLAINTEXT.hex()],
            text=True,
        )
        with self.assertRaises(ValueError):
            parse_trace(text.replace("Round 4\n", "Missing round\n"))
        with self.assertRaises(ValueError):
            parse_trace(text.replace("Ciphertext: 29", "Ciphertext: 00"))

    def test_animated_steps_match_trace_relationships(self):
        trace = load_trace()
        first = trace.rounds[0]
        for row in range(4):
            for col in range(4):
                self.assertEqual(
                    int(trace.after_initial[row][col], 16),
                    int(trace.initial[row][col], 16) ^ int(trace.initial_key[row][col], 16),
                )
                self.assertEqual(first.shift[row][col], first.sub[row][(col + row) % 4])
                self.assertEqual(
                    int(first.key[row][1], 16),
                    int(trace.initial_key[row][1], 16) ^ int(first.key[row][0], 16),
                )
        self.assertEqual(
            "".join(first.mix[row][0] for row in range(4)),
            "ba75f47a",
        )


if __name__ == "__main__":
    unittest.main()
