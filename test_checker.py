import contextlib
import io
import unittest

from checker import check_password, main


class CheckPasswordTests(unittest.TestCase):
    def test_empty_is_weak_with_message(self):
        result = check_password("")
        self.assertEqual(result.label, "weak")
        self.assertEqual(result.suggestions, ["Password must not be empty."])

    def test_length_7_is_weak_even_with_all_character_classes(self):
        self.assertEqual(check_password("Ab1!xyz").label, "weak")

    def test_length_8_is_not_forced_weak(self):
        self.assertEqual(check_password("Ab1!wxyz").label, "medium")

    def test_length_11_misses_length_rule(self):
        result = check_password("Ab1!wxyzuvq")
        self.assertEqual(result.label, "medium")
        self.assertIn("Use at least 12 characters.", result.suggestions)

    def test_length_12_with_all_rules_is_strong(self):
        result = check_password("Ab1!wxyzuvqr")
        self.assertEqual(result.label, "strong")
        self.assertEqual(result.suggestions, [])

    def test_each_missing_rule_gets_a_suggestion(self):
        cases = {
            "AB1!WXYZUVQR": "Add a lowercase letter.",
            "ab1!wxyzuvqr": "Add an uppercase letter.",
            "Ab!!wxyzuvqr": "Add a digit.",
            "Ab1wxyzuvqrs": "Add a symbol.",
        }
        for password, hint in cases.items():
            with self.subTest(password=password):
                result = check_password(password)
                self.assertEqual(result.label, "medium")
                self.assertEqual(result.suggestions, [hint])

    def test_two_rules_is_weak(self):
        self.assertEqual(check_password("abcdefghijkl").label, "weak")

    def test_three_rules_is_medium(self):
        self.assertEqual(check_password("abcdefgh1!").label, "medium")

    def test_common_password_is_weak_case_insensitive(self):
        for password in ("password", "PASSWORD", "123456", "Password1"):
            with self.subTest(password=password):
                result = check_password(password)
                self.assertEqual(result.label, "weak")
                self.assertTrue(result.suggestions)


class MainTests(unittest.TestCase):
    def run_main(self, password):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(lambda prompt: password)
        return code, out.getvalue()

    def test_prints_label_and_suggestions_without_echoing_password(self):
        code, output = self.run_main("abcdefgh1!")
        self.assertEqual(code, 0)
        self.assertIn("Strength: medium", output)
        self.assertIn("- Add an uppercase letter.", output)
        self.assertNotIn("abcdefgh1!", output)

    def test_weak_returns_exit_code_1(self):
        code, output = self.run_main("password")
        self.assertEqual(code, 1)
        self.assertIn("Strength: weak", output)

    def test_strong_returns_exit_code_0(self):
        code, output = self.run_main("Ab1!wxyzuvqr")
        self.assertEqual(code, 0)
        self.assertIn("Strength: strong", output)

    def test_empty_password_does_not_crash(self):
        code, output = self.run_main("")
        self.assertEqual(code, 1)
        self.assertIn("Password must not be empty.", output)


if __name__ == "__main__":
    unittest.main()
