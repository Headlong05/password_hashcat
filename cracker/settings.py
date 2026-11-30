import os
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR / 'vendor'))

HASHES_FILE = PROJECT_DIR / 'hashes.json'
HASHCAT_FILE = PROJECT_DIR / 'hashcat-8.0.0' / 'hashcat.exe'

ALPHABET = '012'
PASSWORD_LENGTH = 4

TARGET_PASSWORD = '9999'

TIMEOUT_SECONDS = 30          
HASHCAT_TIMEOUT_SECONDS = 120 

HASHCAT_MODES = {'MD5': '0', 'SHA-1': '100', 'bcrypt': '3200', 'Argon2id': '34000'}

CPU_WORKERS = os.cpu_count() or 1

ARGON_WORKERS = max(1, CPU_WORKERS // 2)
