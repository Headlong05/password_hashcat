import subprocess
import tempfile
import time
import re
from pathlib import Path

from . import settings


def _search_seconds(output):
    matches = re.findall(r'Time\.Started\.*:\s*[^\r\n]*?\(([^)]*)\)', output)
    if not matches:
        return None
    units = re.findall(r'(\d+)\s*(days?|hours?|mins?|secs?)\b', matches[-1], re.IGNORECASE)
    if not units:
        return None
    multipliers = {'day': 86400, 'hour': 3600, 'min': 60, 'sec': 1}
    total = 0
    for number, unit in units:
        key = next(name for name in multipliers if unit.lower().startswith(name))
        total += int(number) * multipliers[key]
    return total


def _run_batch(algorithm, targets):

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix='hashcat_', dir=settings.PROJECT_DIR) as folder:
        hash_file = Path(folder) / 'hashes.txt'

        hash_file.write_text('\n'.join(dict.fromkeys(targets)) + '\n', encoding='ascii')
        command = [
            str(settings.HASHCAT_FILE),
            '-m', settings.HASHCAT_MODES[algorithm],  
            '-a', '3',                                
            str(hash_file),
            '-D', '2',                                
            '--hex-charset', '-1', settings.ALPHABET.encode('ascii').hex(),
            '?1' * settings.PASSWORD_LENGTH,          
            '--potfile-disable', '--restore-disable', '--status', '--status-timer', '1',
        ]
        try:
            result = subprocess.run(command, cwd=settings.PROJECT_DIR,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    encoding='utf-8', errors='replace',
                                    timeout=settings.HASHCAT_TIMEOUT_SECONDS)
            output, error = result.stdout, result.stderr
            if result.returncode == 0:
                status = 'найдены все хэши'
            elif result.returncode == 1:
                status = 'диапазон исчерпан'
            else:
                status = f'ошибка (код {result.returncode})'
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or b''
            if isinstance(output, bytes):
                output = output.decode('utf-8', errors='replace')
            error = ''
            status = 'таймаут'

    elapsed = time.perf_counter() - started
    found = {}
    for line in output.splitlines():
        for target in targets:
            prefix = target + ':'
            if line.startswith(prefix):
                found[target] = line[len(prefix):]
                break
    if status.startswith('ошибка'):
        detail = (error or output).strip().replace('\n', ' ')
        if detail:
            status += ': ' + detail
    return found, elapsed, status, _search_seconds(output)


def run_hashcat(algorithm, targets):
    if algorithm != 'Argon2id':
        return _run_batch(algorithm, targets)

    unique_targets = list(dict.fromkeys(targets))
    found, elapsed, statuses, search_times = {}, 0.0, [], []
    for number, target in enumerate(unique_targets, 1):
        print(f'  Argon2id: хэш {number} из {len(unique_targets)}...', flush=True)
        partial, seconds, status, search_seconds = _run_batch(algorithm, [target])
        found.update(partial)
        elapsed += seconds
        statuses.append(status)
        search_times.append(search_seconds)

    summary = '; '.join(f'{status}: {statuses.count(status)}'
                        for status in dict.fromkeys(statuses))
    search_seconds = sum(search_times) if all(value is not None for value in search_times) else None
    return found, elapsed, summary, search_seconds
