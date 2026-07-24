"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    🛡️  ULTRA PASSWORD SECURITY SUITE  🛡️                     ║
║                        Advanced Password Analysis Tool                       ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import re
import math
import json
import secrets
import string
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum


class StrengthLevel(Enum):
    CRITICAL = "🚨 CRITICAL"
    WEAK = "❌ WEAK"
    MODERATE = "⚠️ MODERATE"
    STRONG = "✅ STRONG"
    EXCEPTIONAL = "🛡️ EXCEPTIONAL"


@dataclass
class PasswordAnalysis:
    """Data class to store password analysis results."""
    password: str
    score: int
    strength: str
    color: str
    length: int
    entropy: float
    crack_time: str
    charset_size: int
    has_lowercase: bool
    has_uppercase: bool
    has_digits: bool
    has_special: bool
    patterns_found: List[str]
    feedback: List[str]
    warnings: List[str]
    recommendations: List[str]
    timestamp: str


class PasswordAnalyzer:
    """Advanced password strength analyzer with multiple security metrics."""
    
    COMMON_PASSWORDS = {
        'password', '123456', '12345678', 'qwerty', 'abc123', 'monkey', '1234567',
        'letmein', 'trustno1', 'dragon', 'baseball', 'iloveyou', 'master', 'sunshine',
        'ashley', 'bailey', 'shadow', '123123', '654321', 'superman', 'qazwsx',
        'michael', 'football', 'password1', 'password123', 'welcome', 'jesus',
        'ninja', 'mustang', 'password1234', 'admin', 'admin123', 'root', 'toor',
        'pass', 'test', 'guest', 'master123', 'changeme', 'hello', 'charlie',
        'donald', 'password12', 'qwerty123', 'aa123456', 'login', 'princess',
        'starwars', 'whatever', 'solo', 'welcome1', 'flower', 'hottie', 'loveme',
        'zaq1zaq1', 'access', '000000', '696969', 'batman', 'trustno1', 'iloveyou1'
    }
    
    KEYBOARD_PATTERNS = [
        'qwerty', 'qwertyuiop', 'asdf', 'asdfgh', 'asdfghjkl', 'zxcv', 'zxcvbn',
        'zxcvbnm', '1234', '12345', '123456', '1234567', '12345678', 'qazwsx',
        'qweasdzxc', '1qaz', '1qaz2wsx', '2wsx', '3edc', '4rfv', '5tgb', '6yhn',
        '7ujm', '8ik', '9ol', '0pk', '-=', '=[', ']', ';', './', ',<'
    ]
    
    SEQUENTIAL_PATTERNS = [
        '012', '123', '234', '345', '456', '567', '678', '789', '890',
        'abc', 'bcd', 'cde', 'def', 'efg', 'fgh', 'ghi', 'hij', 'ijk',
        'jkl', 'klm', 'lmn', 'mno', 'nop', 'opq', 'pqr', 'qrs', 'rst',
        'stu', 'tuv', 'uvw', 'vwx', 'wxy', 'xyz',
        'cba', 'dcb', 'edc', 'fed', 'gfe', 'hgf', 'ihg', 'jih', 'kji',
        'lkj', 'mlk', 'nml', 'onm', 'pon', 'qpo', 'rqp', 'srq', 'tsr',
        'uts', 'vut', 'wvu', 'xwv', 'yxw', 'zyx'
    ]
    
    REPEATED_PATTERNS = [
        'aaa', 'bbb', 'ccc', 'ddd', 'eee', 'fff', 'ggg', 'hhh', 'iii',
        'jjj', 'kkk', 'lll', 'mmm', 'nnn', 'ooo', 'ppp', 'qqq', 'rrr',
        'sss', 'ttt', 'uuu', 'vvv', 'www', 'xxx', 'yyy', 'zzz',
        '000', '111', '222', '333', '444', '555', '666', '777', '888', '999'
    ]
    
    DATE_PATTERNS = [
        r'(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])',  # MMDD
        r'(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])',  # DDMM
        r'(19|20)\d{2}',  # YYYY
        r'\d{2}(19|20)\d{2}',  # DD/MM/YY or MM/DD/YY
        r'(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])',  # YYYYMMDD
    ]
    
    COMMON_WORDS = [
        'password', 'admin', 'user', 'login', 'welcome', 'hello', 'dragon',
        'master', 'monkey', 'shadow', 'sunshine', 'princess', 'football',
        'baseball', 'soccer', 'hockey', 'batman', 'superman', 'spider',
        'love', 'iloveyou', 'forever', 'friend', 'family', 'god', 'jesus',
        'heaven', 'angel', 'devil', 'killer', 'warrior', 'knight', 'prince',
        'queen', 'king', 'rock', 'roll', 'metal', 'music', 'star', 'moon',
        'sun', 'fire', 'water', 'earth', 'wind', 'storm', 'thunder', 'lightning'
    ]
    
    SPECIAL_CHARS = "!@#$%^&*(),.?\":{}|<>\[\]\\';/`~_+=-"
    
    def __init__(self):
        self.analysis_history: List[PasswordAnalysis] = []
    
    def calculate_charset_size(self, password: str) -> int:
        """Calculate the size of the character set used in the password."""
        charset = 0
        if re.search(r"[a-z]", password):
            charset += 26
        if re.search(r"[A-Z]", password):
            charset += 26
        if re.search(r"[0-9]", password):
            charset += 10
        if re.search(f"[{re.escape(self.SPECIAL_CHARS)}]", password):
            charset += len(self.SPECIAL_CHARS)
        return charset
    
    def calculate_entropy(self, password: str) -> float:
        """Calculate Shannon entropy of the password in bits."""
        charset_size = self.calculate_charset_size(password)
        if charset_size == 0 or len(password) == 0:
            return 0.0
        entropy = len(password) * math.log2(charset_size)
        return round(entropy, 2)
    
    def estimate_crack_time(self, entropy: float) -> str:
        """
        Estimate time to crack password based on entropy.
        Assumes 10 billion guesses per second (high-end GPU cluster).
        """
        if entropy <= 0:
            return "Instant"
        
        guesses = 2 ** entropy
        seconds = guesses / 10_000_000_000
        
        time_units = [
            (31536000 * 1000000000, "Billion years"),
            (31536000 * 1000000, "Million years"),
            (31536000 * 1000, "Thousand years"),
            (31536000 * 100, "Centuries"),
            (31536000, "years"),
            (86400, "days"),
            (3600, "hours"),
            (60, "minutes"),
            (1, "seconds"),
        ]
        
        for divisor, unit in time_units:
            if seconds >= divisor:
                value = seconds / divisor
                if value < 10:
                    return f"{value:.1f} {unit}"
                elif value < 100:
                    return f"{value:.0f} {unit}"
                else:
                    return f"{value:.0f} {unit}"
        
        return "Instant"
    
    def check_patterns(self, password: str) -> List[str]:
        """Check for common weak patterns in the password."""
        found_patterns = []
        password_lower = password.lower()
        
        # Check common passwords
        if password_lower in self.COMMON_PASSWORDS:
            found_patterns.append("Common password (dictionary attack vulnerable)")
        
        # Check keyboard patterns
        for pattern in self.KEYBOARD_PATTERNS:
            if pattern in password_lower:
                found_patterns.append(f"Keyboard pattern detected: '{pattern}'")
                break
        
        # Check sequential patterns
        for pattern in self.SEQUENTIAL_PATTERNS:
            if pattern in password_lower:
                found_patterns.append(f"Sequential pattern: '{pattern}'")
                break
        
        # Check repeated characters
        if re.search(r"(.)\1{2,}", password):
            found_patterns.append("Repeated characters (3+ same character)")
        
        # Check date patterns
        for pattern in self.DATE_PATTERNS:
            if re.search(pattern, password):
                found_patterns.append("Date pattern detected (easily guessable)")
                break
        
        # Check common words
        for word in self.COMMON_WORDS:
            if word in password_lower:
                found_patterns.append(f"Common word: '{word}'")
                break
        
        # Check leet speak substitutions
        leet_map = {'@': 'a', '4': 'a', '3': 'e', '1': 'i', '0': 'o', '$': 's', '5': 's', '7': 't', '!': 'i'}
        decoded = password_lower
        for leet, char in leet_map.items():
            decoded = decoded.replace(leet, char)
        
        for word in self.COMMON_WORDS:
            if word in decoded and word not in password_lower:
                found_patterns.append(f"Leet speak detected: '{word}' substituted")
                break
        
        return found_patterns
    
    def analyze(self, password: str) -> PasswordAnalysis:
        """Perform comprehensive password analysis."""
        score = 0
        feedback = []
        warnings = []
        
        # Basic properties
        length = len(password)
        entropy = self.calculate_entropy(password)
        charset_size = self.calculate_charset_size(password)
        
        has_lower = bool(re.search(r"[a-z]", password))
        has_upper = bool(re.search(r"[A-Z]", password))
        has_digit = bool(re.search(r"[0-9]", password))
        has_special = bool(re.search(f"[{re.escape(self.SPECIAL_CHARS)}]", password))
        
        char_types = sum([has_lower, has_upper, has_digit, has_special])
        
        # Length scoring (0-25 points)
        if length >= 20:
            score += 25
        elif length >= 16:
            score += 22
        elif length >= 14:
            score += 18
        elif length >= 12:
            score += 15
        elif length >= 10:
            score += 12
        elif length >= 8:
            score += 8
        else:
            score += max(0, length * 1.5)
            warnings.append(f"Password too short ({length} chars, minimum 8 recommended)")
        
        # Character variety scoring (0-30 points)
        score += char_types * 7.5
        
        if not has_lower:
            feedback.append("Add lowercase letters (a-z)")
        if not has_upper:
            feedback.append("Add uppercase letters (A-Z)")
        if not has_digit:
            feedback.append("Add numbers (0-9)")
        if not has_special:
            feedback.append("Add special characters (!@#$%^&*)")
        
        # Entropy scoring (0-25 points)
        if entropy >= 80:
            score += 25
        elif entropy >= 60:
            score += 22
        elif entropy >= 50:
            score += 18
        elif entropy >= 40:
            score += 15
        elif entropy >= 30:
            score += 10
        elif entropy >= 20:
            score += 5
        else:
            score += max(0, entropy / 4)
            warnings.append(f"Low entropy ({entropy:.1f} bits) - password is predictable")
        
        # Pattern penalties (0 to -25 points)
        patterns = self.check_patterns(password)
        pattern_penalty = min(25, len(patterns) * 5)
        score -= pattern_penalty
        
        for pattern in patterns:
            warnings.append(pattern)
        
        # Bonus points
        if length >= 16 and char_types == 4:
            score += 10
            feedback.append("✅ Excellent length and character diversity!")
        
        if entropy >= 60 and not patterns:
            score += 5
            feedback.append("✅ High entropy with no predictable patterns!")
        
        # Clamp score
        score = max(0, min(100, score))
        
        # Determine strength level
        if score >= 90:
            strength = StrengthLevel.EXCEPTIONAL.value
            color = "🟢"
        elif score >= 75:
            strength = StrengthLevel.STRONG.value
            color = "🟢"
        elif score >= 50:
            strength = StrengthLevel.MODERATE.value
            color = "🟡"
        elif score >= 25:
            strength = StrengthLevel.WEAK.value
            color = "🟠"
        else:
            strength = StrengthLevel.CRITICAL.value
            color = "🔴"
        
        # Generate recommendations
        recommendations = self._generate_recommendations(
            length, entropy, char_types, patterns, score
        )
        
        analysis = PasswordAnalysis(
            password="*" * len(password),  # Mask the actual password
            score=int(score),
            strength=strength,
            color=color,
            length=length,
            entropy=entropy,
            crack_time=self.estimate_crack_time(entropy),
            charset_size=charset_size,
            has_lowercase=has_lower,
            has_uppercase=has_upper,
            has_digits=has_digit,
            has_special=has_special,
            patterns_found=patterns,
            feedback=feedback,
            warnings=warnings,
            recommendations=recommendations,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        
        self.analysis_history.append(analysis)
        return analysis
    
    def _generate_recommendations(
        self, length: int, entropy: float, char_types: int,
        patterns: List[str], score: int
    ) -> List[str]:
        """Generate personalized security recommendations."""
        recs = []
        
        if length < 12:
            recs.append("📏 Increase password length to at least 12-16 characters")
        
        if length < 20 and score >= 75:
            recs.append("📏 Consider extending to 20+ characters for maximum security")
        
        if entropy < 50:
            recs.append("🎲 Increase randomness - add more character variety")
        
        if char_types < 4:
            recs.append("🔣 Use all 4 character types: lowercase, uppercase, digits, symbols")
        
        if patterns:
            recs.append("🚫 Avoid patterns, sequences, and dictionary words")
        
        if score < 50:
            recs.append("🔐 Use a passphrase: combine 4+ random words with separators")
            recs.append("📱 Use a password manager (Bitwarden, 1Password, KeePass)")
            recs.append("🔄 Enable 2FA on important accounts")
        
        if score >= 75 and not recs:
            recs.append("✅ Your password meets security best practices!")
        
        return recs
    
    def get_history(self) -> List[PasswordAnalysis]:
        """Return analysis history."""
        return self.analysis_history
    
    def export_history(self, filepath: str) -> None:
        """Export analysis history to JSON file."""
        history_data = [asdict(analysis) for analysis in self.analysis_history]
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(history_data, f, indent=2, ensure_ascii=False)
    
    def clear_history(self) -> None:
        """Clear analysis history."""
        self.analysis_history.clear()


class PasswordGenerator:
    """Secure password generator with customizable options."""
    
    def __init__(self):
        self.analyzer = PasswordAnalyzer()
    
    def generate(
        self,
        length: int = 16,
        use_lowercase: bool = True,
        use_uppercase: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
        exclude_ambiguous: bool = False,
        avoid_patterns: bool = True,
        min_entropy: float = 60.0
    ) -> str:
        """Generate a cryptographically secure random password."""
        
        # Build character set
        charset = ""
        
        if use_lowercase:
            charset += string.ascii_lowercase
        if use_uppercase:
            charset += string.ascii_uppercase
        if use_digits:
            charset += string.digits
        if use_special:
            charset += PasswordAnalyzer.SPECIAL_CHARS
        
        if exclude_ambiguous:
            # Remove ambiguous characters: l, I, 1, O, 0
            ambiguous = "lI1O0"
            charset = ''.join(c for c in charset if c not in ambiguous)
        
        if not charset:
            raise ValueError("At least one character type must be selected")
        
        # Generate passwords until one meets entropy requirement
        max_attempts = 100
        for _ in range(max_attempts):
            password = ''.join(secrets.choice(charset) for _ in range(length))
            
            # Ensure at least one of each selected type
            if use_lowercase and not re.search(r"[a-z]", password):
                continue
            if use_uppercase and not re.search(r"[A-Z]", password):
                continue
            if use_digits and not re.search(r"[0-9]", password):
                continue
            if use_special and not re.search(f"[{re.escape(PasswordAnalyzer.SPECIAL_CHARS)}]", password):
                continue
            
            # Check entropy
            analysis = self.analyzer.analyze(password)
            if analysis.entropy >= min_entropy:
                return password
        
        # Return last generated if entropy requirement not met
        return password
    
    def generate_passphrase(
        self,
        word_count: int = 4,
        separator: str = "-",
        capitalize: bool = True,
        add_number: bool = True,
        add_symbol: bool = True
    ) -> str:
        """Generate a memorable passphrase."""
        
        # Common word list (subset of EFF's long wordlist)
        words = [
            "correct", "horse", "battery", "staple", "purple", "monkey", "dish",
            "wizard", "forest", "mountain", "river", "ocean", "sunset", "dawn",
            "thunder", "lightning", "storm", "rainbow", "crystal", "diamond",
            "dragon", "phoenix", "tiger", "eagle", "falcon", "wolf", "bear",
            "shadow", "ghost", "spirit", "magic", "mystery", "adventure",
            "journey", "destiny", "fortune", "harmony", "melody", "rhythm",
            "quantum", "atomic", "cosmic", "stellar", "galaxy", "nebula",
            "zenith", "apex", "peak", "summit", "horizon", "eclipse",
            "silent", "hidden", "secret", "ancient", "eternal", "infinite",
            "noble", "brave", "swift", "calm", "bright", "golden", "silver"
        ]
        
        # Select random words
        selected = secrets.SystemRandom().sample(words, min(word_count, len(words)))
        
        if capitalize:
            selected = [word.capitalize() for word in selected]
        
        passphrase = separator.join(selected)
        
        # Add number
        if add_number:
            num = secrets.randbelow(100) + 1
            passphrase += separator + str(num)
        
        # Add symbol
        if add_symbol:
            symbols = "!@#$%^&*"
            passphrase += secrets.choice(symbols)
        
        return passphrase


def print_visual_report(analysis: PasswordAnalysis) -> str:
    """Generate a detailed ASCII art report."""
    score = analysis.score
    bar_width = 50
    filled = int((score / 100) * bar_width)
    bar = "█" * filled + "░" * (bar_width - filled)
    
    # Character type indicators
    char_types = []
    char_types.append("✓" if analysis.has_lowercase else "✗")
    char_types.append("✓" if analysis.has_uppercase else "✗")
    char_types.append("✓" if analysis.has_digits else "✗")
    char_types.append("✓" if analysis.has_special else "✗")
    
    report = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                      🔐 PASSWORD SECURITY REPORT 🔐                          ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Analyzed: {analysis.password:<66} ║
║  Timestamp: {analysis.timestamp:<65} ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  STRENGTH ASSESSMENT                                                         ║
║  ───────────────────────────────────────────────────────────────────────────  ║
║  Rating:   {analysis.color} {analysis.strength:<59} ║
║  Score:    [{bar}] {score:>3}/100 ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  SECURITY METRICS                                                            ║
║  ───────────────────────────────────────────────────────────────────────────  ║
║  ┌─────────────────────┬─────────────────────┬─────────────────────┐         ║
║  │ Length              │ Entropy             │ Crack Time          │         ║
║  │ {analysis.length:>19} │ {analysis.entropy:>19.2f} │ {analysis.crack_time:>19} │         ║
║  └─────────────────────┴─────────────────────┴─────────────────────┘         ║
║                                                                              ║
║  ┌─────────────────────────────────────────────────────────────────┐         ║
║  │ Character Types:  [{char_types[0]}] Lowercase  [{char_traits[1]}] Uppercase  [{char_traits[2]}] Digits  [{char_traits[3]}] Special │         ║
║  │ Charset Size:     {analysis.charset_size:>49} │         ║
║  └─────────────────────────────────────────────────────────────────┘         ║
╠══════════════════════════════════════════════════════════════════════════════╣"""
    
    # Warnings section
    if analysis.warnings:
        report += "\n║  ⚠️  SECURITY WARNINGS:"
        for warning in analysis.warnings[:5]:
            truncated = warning[:68]
            report += f"\n║      • {truncated:<68} ║"
        if len(analysis.warnings) > 5:
            report += f"\n║      ... and {len(analysis.warnings) - 5} more warnings"
    else:
        report += "\n║  ✅  No security issues detected!"
    
    # Feedback section
    if analysis.feedback:
        report += "\n║                                                                              ║"
        report += "\n║  💡  POSITIVE FEEDBACK:"
        for fb in analysis.feedback[:3]:
            truncated = fb[:68]
            report += f"\n║      • {truncated:<68} ║"
    
    # Recommendations section
    if analysis.recommendations:
        report += "\n║                                                                              ║"
        report += "\n║  📋  RECOMMENDATIONS:"
        for rec in analysis.recommendations[:5]:
            truncated = rec[:68]
            report += f"\n║      {truncated:<68} ║"
    
    report += "\n╚══════════════════════════════════════════════════════════════════════════════╝"
    
    return report


def print_menu() -> None:
    """Print the main menu."""
    menu = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                         🛡️  PASSWORD SECURITY SUITE  🛡️                     ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║    [1] 🔍 Analyze Password Strength                                          ║
║    [2] 🎲 Generate Secure Password                                           ║
║    [3] 📝 Generate Memorable Passphrase                                      ║
║    [4] 📊 View Analysis History                                              ║
║    [5] 💾 Export History to JSON                                             ║
║    [6] 🗑️  Clear History                                                     ║
║    [7] ℹ️  Help & Information                                                ║
║    [0] 🚪 Exit                                                               ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    print(menu)


def print_help() -> None:
    """Print help information."""
    help_text = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                           📖 HELP & INFORMATION                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  PASSWORD STRENGTH SCORING                                                   ║
║  ─────────────────────────────────                                           ║
║  • Score is calculated based on:                                             ║
║    - Length (25 points max)                                                  ║
║    - Character variety (30 points max)                                       ║
║    - Entropy/randomness (25 points max)                                      ║
║    - Pattern penalties (-25 points max)                                      ║
║    - Bonus points for excellence                                             ║
║                                                                              ║
║  STRENGTH LEVELS                                                             ║
║  ───────────────                                                             ║
║  🟢 EXCEPTIONAL (90-100): Excellent password, highly secure                  ║
║  🟢 STRONG (75-89):    Very good password, well protected                    ║
║  🟡 MODERATE (50-74):  Acceptable but could be improved                      ║
║  🟠 WEAK (25-49):      Vulnerable password, improvement needed               ║
║  🔴 CRITICAL (0-24):   Highly vulnerable, change immediately!                ║
║                                                                              ║
║  ENTROPY GUIDE                                                               ║
║  ─────────────                                                               ║
║  • < 30 bits:  Very weak, instantly crackable                                ║
║  • 30-40 bits: Weak, crackable in minutes                                    ║
║  • 40-50 bits: Moderate, crackable in hours/days                             ║
║  • 50-60 bits: Good, crackable in months/years                               ║
║  • 60-80 bits: Strong, crackable in centuries                                ║
║  • > 80 bits:  Exceptional, practically uncrackable                          ║
║                                                                              ║
║  BEST PRACTICES                                                              ║
║  ──────────────                                                              ║
║  ✓ Use at least 12-16 characters (20+ for sensitive accounts)                ║
║  ✓ Mix uppercase, lowercase, numbers, and symbols                            ║
║  ✓ Avoid dictionary words, patterns, and personal info                       ║
║  ✓ Use unique passwords for each account                                     ║
║  ✓ Consider using a password manager                                         ║
║  ✓ Enable two-factor authentication (2FA) where available                    ║
║  ✓ Consider passphrases for memorability                                     ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    print(help_text)


def main():
    """Main application entry point."""
    analyzer = PasswordAnalyzer()
    generator = PasswordGenerator()
    
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    🛡️  ULTRA PASSWORD SECURITY SUITE  🛡️                     ║
║                        Advanced Password Analysis Tool                       ║
║                                                                              ║
║     Analyze • Generate • Protect • Secure                                    ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")
    
    while True:
        print_menu()
        choice = input("  Enter your choice (0-7): ").strip()
        
        if choice == "0":
            print("\n  🛡️  Stay secure! Goodbye.\n")
            break
        
        elif choice == "1":
            print("\n" + "─" * 80)
            pwd = input("  Enter password to analyze: ")
            
            if not pwd:
                print("  ❌ Password cannot be empty!")
                continue
            
            analysis = analyzer.analyze(pwd)
            print(print_visual_report(analysis))
        
        elif choice == "2":
            print("\n" + "─" * 80)
            print("  🔐 PASSWORD GENERATOR OPTIONS")
            print("─" * 80)
            
            try:
                length = int(input("  Password length (16-128, default 16): ") or "16")
                length = max(4, min(128, length))
                
                use_lower = input("  Include lowercase? (Y/n): ").strip().lower() != 'n'
                use_upper = input("  Include uppercase? (Y/n): ").strip().lower() != 'n'
                use_digits = input("  Include digits? (Y/n): ").strip().lower() != 'n'
                use_special = input("  Include special chars? (Y/n): ").strip().lower() != 'n'
                exclude_ambiguous = input("  Exclude ambiguous (l,I,1,O,0)? (y/N): ").strip().lower() == 'y'
                
                password = generator.generate(
                    length=length,
                    use_lowercase=use_lower,
                    use_uppercase=use_upper,
                    use_digits=use_digits,
                    use_special=use_special,
                    exclude_ambiguous=exclude_ambiguous
                )
                
                print(f"\n  ✅ Generated Password: {password}")
                
                # Analyze the generated password
                analysis = analyzer.analyze(password)
                print(f"  📊 Strength: {analysis.color} {analysis.strength}")
                print(f"  📏 Entropy: {analysis.entropy:.2f} bits")
                print(f"  ⏱️  Crack Time: {analysis.crack_time}")
                
            except ValueError as e:
                print(f"  ❌ Error: {e}")
        
        elif choice == "3":
            print("\n" + "─" * 80)
            print("  📝 PASSPHRASE GENERATOR")
            print("─" * 80)
            
            try:
                word_count = int(input("  Number of words (3-8, default 4): ") or "4")
                word_count = max(3, min(8, word_count))
                
                separator = input("  Word separator (default '-'): ") or "-"
                capitalize = input("  Capitalize words? (Y/n): ").strip().lower() != 'n'
                add_number = input("  Add number at end? (Y/n): ").strip().lower() != 'n'
                add_symbol = input("  Add symbol at end? (Y/n): ").strip().lower() != 'n'
                
                passphrase = generator.generate_passphrase(
                    word_count=word_count,
                    separator=separator,
                    capitalize=capitalize,
                    add_number=add_number,
                    add_symbol=add_symbol
                )
                
                print(f"\n  ✅ Generated Passphrase: {passphrase}")
                
                # Analyze the generated passphrase
                analysis = analyzer.analyze(passphrase)
                print(f"  📊 Strength: {analysis.color} {analysis.strength}")
                print(f"  📏 Entropy: {analysis.entropy:.2f} bits")
                print(f"  ⏱️  Crack Time: {analysis.crack_time}")
                
            except ValueError as e:
                print(f"  ❌ Error: {e}")
        
        elif choice == "4":
            history = analyzer.get_history()
            
            if not history:
                print("\n  📭 No analysis history yet.")
            else:
                print(f"\n  📊 ANALYSIS HISTORY ({len(history)} entries)")
                print("─" * 80)
                print(f"  {'#':<4} {'Time':<20} {'Strength':<20} {'Score':<8} {'Entropy':<10}")
                print("─" * 80)
                
                for i, analysis in enumerate(history[-10:], 1):  # Show last 10
                    print(f"  {i:<4} {analysis.timestamp:<20} {analysis.strength:<20} {analysis.score:<8} {analysis.entropy:<10.2f}")
                
                if len(history) > 10:
                    print(f"  ... and {len(history) - 10} more entries")
        
        elif choice == "5":
            filepath = input("  Enter file path (default: password_history.json): ").strip()
            filepath = filepath or "password_history.json"
            
            try:
                analyzer.export_history(filepath)
                print(f"  ✅ History exported to: {filepath}")
            except Exception as e:
                print(f"  ❌ Export failed: {e}")
        
        elif choice == "6":
            confirm = input("  Are you sure you want to clear history? (y/N): ").strip().lower()
            if confirm == 'y':
                analyzer.clear_history()
                print("  🗑️  History cleared.")
            else:
                print("  ❌ Cancelled.")
        
        elif choice == "7":
            print_help()
        
        else:
            print("  ❌ Invalid choice. Please enter 0-7.")
        
        input("\n  Press Enter to continue...")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n  🛡️  Interrupted. Stay secure!\n")
    except Exception as e:
        print(f"\n  ❌ Error: {e}\n")
