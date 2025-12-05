import re
import math
from dataclasses import dataclass
from typing import Dict, List, Tuple

# -------------------------------------------------------
# Constants
# -------------------------------------------------------

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "111111", "1234567",
    "sunshine", "qwerty", "iloveyou", "princess", "admin", "welcome", "lovely",
    "password1", "1234", "1234567890", "000000", "abcdef", "qwerty123",
    "1q2w3e4r", "dragon", "baseball", "football", "monkey", "letmein", "shadow",
    "master", "696969", "abc123", "superman", "trustno1", "flower", "solo",
    "passw0rd", "starwars", "hello", "freedom", "whatever", "zaq1zaq1",
    "password123", "michael", "daniel", "access", "6969", "batman", "charlie"
}

SYMBOLS = r"""!\"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""

CHAR_CLASS_REGEX = {
    "lower": r"[a-z]",
    "upper": r"[A-Z]",
    "digits": r"[0-9]",
    "symbols": f"[{re.escape(SYMBOLS)}]"
}

CHAR_CLASS_POOL_SIZES = {
    "lower": 26,
    "upper": 26,
    "digits": 10,
    "symbols": 32,  # approx printable symbols count
}

# -------------------------------------------------------
# Data Model
# -------------------------------------------------------

@dataclass
class PasswordAnalysis:
    password: str
    length: int
    classes: Dict[str, bool]
    entropy_bits: float
    estimated_crack_time: str
    score: int
    label: str
    suggestions: List[str]

# -------------------------------------------------------
# Character Class / Pool Calculations
# -------------------------------------------------------

def get_char_classes(password: str) -> Dict[str, bool]:
    return {key: bool(re.search(pattern, password))
            for key, pattern in CHAR_CLASS_REGEX.items()}

def get_pool_size(classes: Dict[str, bool]) -> int:
    return sum(CHAR_CLASS_POOL_SIZES[k] for k, exists in classes.items() if exists)

# -------------------------------------------------------
# Entropy & Brute Force Estimates
# -------------------------------------------------------

def compute_entropy(password: str) -> float:
    classes = get_char_classes(password)
    pool = get_pool_size(classes)
    return 0.0 if pool == 0 else len(password) * math.log2(pool)

def estimate_crack_time(password: str, rate: float) -> float:
    classes = get_char_classes(password)
    pool = get_pool_size(classes)
    if pool == 0:
        return 0.0
    log2_comb = len(password) * math.log2(pool)
    return (2 ** (log2_comb - 1)) / rate  # average tries

def human_time(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds*1000:.2f} ms"

    intervals = [
        ("years", 365 * 24 * 3600),
        ("days", 24 * 3600),
        ("hours", 3600),
        ("minutes", 60),
        ("seconds", 1)
    ]

    parts = []
    for name, sec in intervals:
        if seconds >= sec:
            value = int(seconds // sec)
            seconds -= value * sec
            parts.append(f"{value} {name}")

    return ", ".join(parts[:2]) if parts else f"{seconds:.2f} seconds"

# -------------------------------------------------------
# Scoring & Suggestions
# -------------------------------------------------------

def score_password(password: str) -> Tuple[int, List[str]]:
    score = 0
    suggestions = []

    # length scoring
    if len(password) >= 8:
        score += 2
    elif len(password) >= 6:
        score += 1
    else:
        suggestions.append("Make your password at least 8 characters long.")

    # class scoring
    classes = get_char_classes(password)
    class_count = sum(classes.values())

    if class_count >= 3:
        score += 3
    elif class_count == 2:
        score += 2
        suggestions.append("Add more character types (uppercase, digits, symbols).")
    else:
        suggestions.append("Use a mix of uppercase, lowercase, digits, and symbols.")

    # entropy scoring
    ent = compute_entropy(password)
    if ent >= 60:
        score += 3
    elif ent >= 40:
        score += 2
    elif ent >= 28:
        score += 1
        suggestions.append("Increase length and character variety to raise entropy.")

    # common/trivial password checks
    lower = password.lower()
    if lower in COMMON_PASSWORDS:
        score = max(score - 4, 0)
        suggestions.append("This is a commonly used password — change it immediately.")

    if re.fullmatch(r"[a-zA-Z]+|\d+", password):
        suggestions.append("Avoid using only letters or only numbers.")

    if re.search(r"(.)\1\1", password):
        suggestions.append("Avoid repeated characters like 'aaa'.")

    if lower in {"password", "passw0rd", "123456"}:
        suggestions.append("Don't use trivial passwords.")

    return score, suggestions

def score_label(score: int) -> str:
    if score >= 7:
        return "Very Strong"
    if score >= 5:
        return "Strong"
    if score >= 3:
        return "Moderate"
    return "Weak"

# -------------------------------------------------------
# Main Analyzer
# -------------------------------------------------------

def analyze(password: str, rate: float = 1e9) -> PasswordAnalysis:
    ent = compute_entropy(password)
    classes = get_char_classes(password)
    crack_time = human_time(estimate_crack_time(password, rate))
    score, suggestions = score_password(password)
    label = score_label(score)

    return PasswordAnalysis(
        password=password,
        length=len(password),
        classes=classes,
        entropy_bits=round(ent, 2),
        estimated_crack_time=crack_time,
        score=score,
        label=label,
        suggestions=suggestions
    )

# -------------------------------------------------------
# Output Formatting
# -------------------------------------------------------

def pretty_print(result: PasswordAnalysis):
    print("=" * 60)
    print(f"Password: {result.password}")
    print(f"Length: {result.length}")
    print("Character classes:", ", ".join(k for k, v in result.classes.items() if v) or "none")
    print(f"Estimated entropy: {result.entropy_bits} bits")
    print(f"Estimated brute-force time: {result.estimated_crack_time}")
    print(f"Score: {result.score} ({result.label})")

    if result.suggestions:
        print("Suggestions:")
        for s in result.suggestions:
            print(f" - {s}")

    print("=" * 60)

# -------------------------------------------------------
# CLI / Interactive Input
# -------------------------------------------------------

def main():
    print("Password Strength Checker")
    print("Type 'exit' to quit.")
    while True:
        pw = input("Enter password to analyze: ").strip()
        if pw.lower() == "exit":
            break
        pretty_print(analyze(pw))

if __name__ == "__main__":
    main()
