import hashlib
from . import settings
import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret


def create_hashes(password):
    data = password.encode('ascii')
    return {
        'MD5': hashlib.md5(data).hexdigest(),
        'SHA-1': hashlib.sha1(data).hexdigest(),
        'bcrypt': bcrypt.hashpw(data, bcrypt.gensalt(rounds=10)).decode('ascii'),
        'Argon2id': hash_secret(data, b'saltsalt', time_cost=3, memory_cost=65536,
                                parallelism=2, hash_len=32, type=Type.ID).decode('ascii'),
    }


def check_batch(task):
    algorithm, target, candidates = task
    verifier = PasswordHasher() if algorithm == 'Argon2id' else None
    for candidate in candidates:
        data = candidate.encode('ascii')
        if algorithm in ('MD5', 'SHA-1'):
            name = algorithm.replace('-', '').lower()
            matches = hashlib.new(name, data).hexdigest() == target
        elif algorithm == 'bcrypt':
            matches = bcrypt.checkpw(data, target.encode('ascii'))
        elif algorithm == 'Argon2id':
            try:
                matches = verifier.verify(target, candidate)
            except VerifyMismatchError:
                matches = False
        else:
            raise ValueError(f'Неизвестный алгоритм: {algorithm}')
        if matches:
            return candidate
    return None

