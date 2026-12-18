"""Command-line password strength checker."""
import getpass
import string
import sys
from typing import Callable, List, NamedTuple

MIN_LENGTH = 8
STRONG_LENGTH = 12
MEDIUM_SCORE = 3
STRONG_SCORE = 5

COMMON_PASSWORDS = frozenset({
    "password", "123456", "12345678", "qwerty", "abc123", "letmein",
    "welcome", "admin", "iloveyou", "monkey", "111111", "password1",
})


class Result(NamedTuple):
    label: str
    suggestions: List[str]


def check_password(password: str) -> Result:
    if not password:
        return Result("weak", ["Password must not be empty."])

    rules = [
        (len(password) >= STRONG_LENGTH, f"Use at least {STRONG_LENGTH} characters."),
        (any(c.islower() for c in password), "Add a lowercase letter."),
        (any(c.isupper() for c in password), "Add an uppercase letter."),
        (any(c.isdigit() for c in password), "Add a digit."),
        (any(c in string.punctuation for c in password), "Add a symbol."),
    ]
    suggestions = [hint for passed, hint in rules if not passed]
    score = sum(1 for passed, _ in rules if passed)

    if len(password) < MIN_LENGTH:
        suggestions.insert(0, f"Use at least {MIN_LENGTH} characters.")
        return Result("weak", list(dict.fromkeys(suggestions)))
    if password.lower() in COMMON_PASSWORDS:
        return Result("weak", ["This is a commonly used password. Choose another."] + suggestions)
    if score >= STRONG_SCORE:
        return Result("strong", [])
    if score >= MEDIUM_SCORE:
        return Result("medium", suggestions)
    return Result("weak", suggestions)


def main(read_password: Callable[[str], str] = getpass.getpass) -> int:
    result = check_password(read_password("Password: "))
    print(f"Strength: {result.label}")
    for hint in result.suggestions:
        print(f"- {hint}")
    return 1 if result.label == "weak" else 0


if __name__ == "__main__":
    sys.exit(main())
