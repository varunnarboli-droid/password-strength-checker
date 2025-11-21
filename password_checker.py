"""
Password Strength Checker
Author: ChatGPT (example project)
Save as: password_checker.py

Usage:
    python password_checker.py "YourP@ssw0rd!"

This tool scores a password, estimates entropy and brute-force time,
checks against a small built-in common-password list, and provides suggestions.
"""

import re
import math
import argparse
from typing import Tuple, List

# Small list of common passwords for quick checks (you can expand this)
COMMON_PASSWORDS = {
    "123456","password","123456789","12345678","12345","111111","1234567","sunshine",
    "qwerty","iloveyou","princess","admin","welcome","lovely","password1","1234",
    "1234567890","000000","abcdef","qwerty123","1q2w3e4r","dragon","baseball",
    "football","monkey","letmein","shadow","master","696969","abc123","superman",
    "trustno1","flower","solo","passw0rd","starwars","hello","freedom","whatever",
    "zaq1zaq1","password123","michael","daniel","access","6969","batman","charlie"
}

SYMBOLS = r"""!\"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""

def char_classes(password: str) -> dict:
    return {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"[0-9]", password)),
        "symbols": bool(re.search(r"[{}]".format(re.escape(SYMBOLS)), password))
    }

def pool_size_from_classes(classes: dict) -> int:
    size = 0
    if classes["lower"]:
        size += 26
    if classes["upper"]:
        size += 26
    if classes["digits"]:
        size += 10
    if classes["symbols"]:
        # approximate common printable symbols count
        size += 32
    return size

def entropy_bits(password: str) -> float:
    classes = char_classes(password)
    pool = pool_size_from_classes(classes)
    if pool == 0:
        return 0.0
    # entropy approx: length * log2(pool)
    return len(password) * math.log2(pool)

def estimate_bruteforce_time_seconds(password: str, guesses_per_second: float = 1e9) -> float:
    # Use combinations = pool_size ** length and assume on average half must be tried
    classes = char_classes(password)
    pool = pool_size_from_classes(classes)
    if pool == 0:
        return 0.0
    # compute log2 of combinations to avoid overflow: log2(comb) = length * log2(pool)
    log2_comb = len(password) * math.log2(pool)
    # combinations = 2 ** log2_comb
    # average attempts = combinations / 2
    # time_seconds = (2**log2_comb) / 2 / guesses_per_second = 2**(log2_comb - 1) / rate
    # compute using exp/log to avoid huge numbers:
    # time_seconds = 2**(log2_comb - 1) / rate
    return (2 ** (log2_comb - 1)) / guesses_per_second

def human_readable_seconds(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds*1000:.2f} ms"
    intervals = [
        ("years", 365*24*3600),
        ("days", 24*3600),
        ("hours", 3600),
        ("minutes", 60),
        ("seconds", 1)
    ]
    parts = []
    remainder = seconds
    for name, count in intervals:
        if remainder >= count:
            val = int(remainder // count)
            remainder = remainder - val*count
            parts.append(f"{val} {name}")
    if not parts:
        return f"{seconds:.2f} seconds"
    return ", ".join(parts[:2])  # show top 2 units

def score_password(password: str) -> Tuple[int, List[str]]:
    suggestions = []
    score = 0

    length = len(password)
    if length >= 8:
        score += 2
    elif length >= 6:
        score += 1
    else:
        suggestions.append("Make your password at least 8 characters long.")

    classes = char_classes(password)
    class_count = sum(classes.values())
    if class_count >= 3:
        score += 3
    elif class_count == 2:
        score += 2
        suggestions.append("Add more character types (uppercase, digits, symbols).")
    else:
        suggestions.append("Use a mix of uppercase, lowercase, digits, and symbols.")

    # entropy contribution
    ent = entropy_bits(password)
    if ent >= 60:
        score += 3
    elif ent >= 40:
        score += 2
    elif ent >= 28:
        score += 1
        suggestions.append("Increase length and character variety to raise entropy.")

    # common password check
    if password.lower() in COMMON_PASSWORDS:
        score = max(score - 4, 0)
        suggestions.append("Your password is a commonly used password — change it immediately.")
    # simple patterns
    if re.fullmatch(r"(?:\d+|[a-zA-Z]+)", password):
        suggestions.append("Avoid using only letters or only numbers.")
    if re.search(r"(.)\1\1", password):
        suggestions.append("Avoid repeated characters (e.g., 'aaa').")
    if password.lower() in ("password", "passw0rd", "123456"):
        suggestions.append("Don't use trivial passwords.")

    return score, suggestions

def strength_label(score: int) -> str:
    if score >= 7:
        return "Very Strong"
    if score >= 5:
        return "Strong"
    if score >= 3:
        return "Moderate"
    return "Weak"

def analyze(password: str, rate: float = 1e9) -> dict:
    ent = entropy_bits(password)
    time_s = estimate_bruteforce_time_seconds(password, guesses_per_second=rate)
    sc, suggestions = score_password(password)
    return {
        "password": password,
        "length": len(password),
        "classes": char_classes(password),
        "entropy_bits": round(ent, 2),
        "estimated_crack_time": human_readable_seconds(time_s),
        "score": sc,
        "label": strength_label(sc),
        "suggestions": suggestions
    }

def pretty_print(result: dict):
    print("="*60)
    print(f"Password: {result['password']}")
    print(f"Length: {result['length']}")
    classes = [k for k,v in result['classes'].items() if v]
    print(f"Character classes present: {', '.join(classes) if classes else 'none'}")
    print(f"Estimated entropy: {result['entropy_bits']} bits")
    print(f"Estimated average brute-force time (@1e9 guesses/sec): {result['estimated_crack_time']}")
    print(f"Score: {result['score']} ({result['label']})")
    if result['suggestions']:
        print("Suggestions:")
        for s in result['suggestions']:
            print(" - " + s)
    print("="*60)

def main():
    parser = argparse.ArgumentParser(description="Password Strength Checker")
    parser.add_argument("passwords", nargs="+", help="Password(s) to analyze")
    parser.add_argument("--rate", type=float, default=1e9, help="Guesses per second for crack-time estimate (default 1e9)")
    args = parser.parse_args()

    for pw in args.passwords:
        res = analyze(pw, rate=args.rate)
        pretty_print(res)

if __name__ == "__main__":
    main()
