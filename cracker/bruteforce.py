import itertools
import time
from concurrent.futures import TimeoutError, as_completed, wait

from . import settings
from .hashing import check_batch


def find_password(algorithm, target, pool):
    """Распределить варианты между процессами и дождаться совпадения или остановки."""
    workers = settings.ARGON_WORKERS if algorithm == 'Argon2id' else settings.CPU_WORKERS
    space_size = len(settings.ALPHABET) ** settings.PASSWORD_LENGTH

    if algorithm in ('MD5', 'SHA-1'):
        batch_size = max(1, min(1000, space_size // (workers * 4)))
    else:
        batch_size = 1

    candidates = (''.join(chars) for chars in
                  itertools.product(settings.ALPHABET, repeat=settings.PASSWORD_LENGTH))
    started = time.perf_counter()
    deadline = started + settings.TIMEOUT_SECONDS

    while True:
        if time.perf_counter() >= deadline:
            return None, time.perf_counter() - started, 'таймаут'
        batches = [list(itertools.islice(candidates, batch_size)) for _ in range(workers)]
        futures = [pool.submit(check_batch, (algorithm, target, batch))
                   for batch in batches if batch]
        if not futures:
            return None, time.perf_counter() - started, 'диапазон исчерпан'

        found = None
        timed_out = False
        try:
            remaining = max(0, deadline - time.perf_counter())
            for future in as_completed(futures, timeout=remaining):
                result = future.result()
                if result is not None:
                    found = result
                    break
        except TimeoutError:
            timed_out = True

        for future in futures:
            future.cancel()
        wait(futures)
        elapsed = time.perf_counter() - started
        if found is not None:
            return found, elapsed, None
        if timed_out or time.perf_counter() >= deadline:
            return None, elapsed, 'таймаут'
