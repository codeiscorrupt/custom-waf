import re

# SQLi signatures
SQLI_PATTERNS = [
    r"(?i)(\bor\b\s+\d+=\d+)",            # OR 1=1
    r"(?i)union(\s|/\*.*?\*/)+select",    # UNION SELECT (with obfuscation)
    r"(?i)'\s*or\s*'",                    # ' OR '
    r"(?i)--\s*$",                        # SQL comment --
    r"(?i);\s*drop\s+table",              # DROP TABLE
    r"(?i)'\s*;\s*",                      # ';
    r"(?i)'\s*=\s*'",                     # '='
    r"(?i)select\s+.*\s+from\s+",         # SELECT ... FROM
    r"(?i)insert\s+into\s+",             # INSERT INTO
    r"(?i)delete\s+from\s+",             # DELETE FROM
    r"(?i)update\s+\w+\s+set\s+",        # UPDATE ... SET
    r"(?i)sleep\s*\(\s*\d+\s*\)",        # sleep() - blind SQLi
    r"(?i)benchmark\s*\(",               # benchmark() - blind SQLi
    r"(?i)waitfor\s+delay",              # WAITFOR DELAY (MSSQL)
    r"(?i)(\bxp_cmdshell\b)",            # xp_cmdshell (MSSQL RCE)
    r"(?i)information_schema",           # schema enumeration
    r"(?i)load_file\s*\(",               # file read
    r"(?i)into\s+(out|dump)file",        # file write
]

# XSS signatures
XSS_PATTERNS = [
    r"(?i)<script.*?>",                  # <script>
    r"(?i)javascript\s*:",               # javascript:
    r"(?i)<[^>]+\son\w+\s*=",           # onerror=, onload=, etc.
    r"(?i)<iframe.*?>",                  # <iframe>
    r"(?i)<img[^>]+src\s*=\s*['\"]?javascript", # <img src=javascript:
    r"(?i)<svg.*?onload",               # <svg onload=
    r"(?i)document\s*\.\s*cookie",      # cookie stealing
    r"(?i)document\s*\.\s*write\s*\(",  # document.write
    r"(?i)eval\s*\(",                   # eval()
    r"(?i)<object.*?>",                 # <object>
    r"(?i)<embed.*?>",                  # <embed>
    r"(?i)vbscript\s*:",                # vbscript:
]

# Path Traversal
TRAVERSAL_PATTERNS = [
    r"(\.\./){2,}",                     # ../../
    r"(?i)%2e%2e[%2f|/]",              # URL encoded ../
    r"(?i)/etc/passwd",                 # Linux sensitive file
    r"(?i)/etc/shadow",
    r"(?i)c:\\windows\\",              # Windows path
    r"(?i)boot\.ini",
]

# Command Injection
CMDI_PATTERNS = [
    r"(?i);\s*(ls|cat|whoami|id|uname|pwd|wget|curl)\b",  # ; command
    r"(?i)\|\s*(ls|cat|whoami|id|uname|pwd|wget|curl)\b", # | command
    r"(?i)`[^`]+`",                     # backtick execution
    r"(?i)\$\([^)]+\)",                # $(command)
]

ALL_PATTERNS = SQLI_PATTERNS + XSS_PATTERNS + TRAVERSAL_PATTERNS + CMDI_PATTERNS

def inspect(value):
    """Returns the matched rule if malicious, None if clean."""
    for pattern in ALL_PATTERNS:
        if re.search(pattern, value):
            return pattern
    return None