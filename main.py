import sys
from concurrent.futures import ProcessPoolExecutor

from cracker import settings
from cracker.bruteforce import find_password
from cracker.gpu_hashcat import run_hashcat
from cracker.hashing import create_hashes


def prepare_test():
    alphabet = settings.ALPHABET
    target = settings.TARGET_PASSWORD
    if not alphabet or any(not 33 <= ord(char) <= 126 for char in alphabet) or len(set(alphabet)) != len(alphabet):
        raise ValueError('Алфавит должен содержать разные печатные ASCII-символы без пробелов')
    if len(target) != settings.PASSWORD_LENGTH or not target.isascii():
        raise ValueError(f'Тестовый пароль должен содержать {settings.PASSWORD_LENGTH} ASCII-символов')
    if all(char in alphabet for char in target):
        raise ValueError('Для полного перебора пароль должен содержать символ вне алфавита')
    if settings.PASSWORD_LENGTH < 1 or settings.TIMEOUT_SECONDS <= 0 or settings.HASHCAT_TIMEOUT_SECONDS <= 0:
        raise ValueError('Длина и таймаут должны быть больше нуля')
    if not settings.HASHCAT_FILE.is_file():
        raise FileNotFoundError('Не найден hashcat-8.0.0/hashcat.exe')
    return [('Тест', None, create_hashes(target))]


def test_hashcat(data):
    print('\n=== 1. HASHCAT: GPU ===', flush=True)
    results = {}
    for level, _, digests in data:
        for algorithm, target in digests.items():
            print(f'\n{level}, {algorithm}: запуск...', flush=True)
            found, elapsed, status, search_seconds = run_hashcat(algorithm, [target])
            password = found.get(target)
            results[(level, algorithm)] = (password, elapsed, status, search_seconds)
            print(f'  Результат: {password if password is not None else status}; время: {elapsed:.3f} с', flush=True)
            if search_seconds is None:
                print('  Время работы Hashcat: нет данных в его статусе', flush=True)
            else:
                suffix = ' (последний статус до остановки)' if 'таймаут' in status or 'ошибка' in status else ''
                print(f'  Время работы Hashcat: {search_seconds} с{suffix}', flush=True)
    return results


def test_own_tool(data):
    print('\n=== 2. СОБСТВЕННЫЙ ПЕРЕБОРЩИК: CPU и процессы ===', flush=True)
    results = {}
    with ProcessPoolExecutor(max_workers=settings.CPU_WORKERS) as pool:
        for level, _, digests in data:
            for algorithm, target in digests.items():
                print(f'\n{level}, {algorithm}: запуск...', flush=True)
                found, elapsed, status = find_password(algorithm, target, pool)
                results[(level, algorithm)] = (found, elapsed, status)
                print(f'  Результат: {found if found is not None else status}; время: {elapsed:.3f} с', flush=True)
    return results


def print_summary(data, hashcat_results, python_results):
    """Показать время обоих инструментов для одного и того же хэша."""
    print('\n=== ИТОГИ: время полного запуска, секунды ===')
    print(f'{"Уровень":16} {"Алгоритм":10} {"Hashcat полное":>18} {"Hashcat работа":>14} {"Python":>18} {"HC / Python":>12}')
    for level, _, digests in data:
        for algorithm in digests:
            hc_password, hc_time, hc_status, search_seconds = hashcat_results[(level, algorithm)]
            py_password, py_time, py_status = python_results[(level, algorithm)]
            hc = f'{hc_time:.3f} с' if hc_password is not None else f'{hc_status} ({hc_time:.3f} с)'
            py = f'{py_time:.3f} с' if py_password is not None else f'{py_status} ({py_time:.3f} с)'
            complete = hc_status.startswith('диапазон исчерпан') and py_status == 'диапазон исчерпан'
            ratio = f'{hc_time / py_time:.2f}x' if complete and py_time > 0 else '—'
            search = f'{search_seconds} с' if search_seconds is not None else 'нет данных'
            if search_seconds is not None and ('таймаут' in hc_status or 'ошибка' in hc_status):
                search += '*'
            print(f'{level:16} {algorithm:10} {hc:>18} {search:>14} {py:>18} {ratio:>12}')
    print('Диапазон исчерпан: проверены все варианты. Таймаут: поиск мог не начаться или остаться незавершённым.')
    print('Время включает запуск и подготовку. Порядок перебора и устройства могут различаться.')
    print('HC / Python — отношение полных времён; больше 1 означает больший срок Hashcat.')
    print('Hashcat работа — время из статуса Hashcat, округлённое до секунд; * — последний статус до остановки.')


def main():
    """Проверить настройки и последовательно запустить обе части стенда."""
    data = prepare_test()
    print(f'Алфавит: {settings.ALPHABET}, длина: {settings.PASSWORD_LENGTH}, '
          f'вариантов: {len(settings.ALPHABET) ** settings.PASSWORD_LENGTH}')
    print(f'Процессов Python: {settings.CPU_WORKERS}; для Argon2 одновременно до '
          f'{settings.ARGON_WORKERS}. Таймаут Python: {settings.TIMEOUT_SECONDS} с; '
          f'таймаут hashcat: {settings.HASHCAT_TIMEOUT_SECONDS} с (включая подготовку).')
    print(f'Тестовый пароль: {settings.TARGET_PASSWORD} (отсутствует в диапазоне).')
    print('Параметры: bcrypt cost=10; Argon2id m=65536 КиБ, t=3, p=2.')
    for algorithm, digest in data[0][2].items():
        print(f'  {algorithm}: {digest}')
    hashcat_results = test_hashcat(data)
    python_results = test_own_tool(data)
    print_summary(data, hashcat_results, python_results)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nРабота остановлена пользователем.')
    except (ValueError, OSError, KeyError) as exc:
        print(f'Ошибка: {exc}', file=sys.stderr)
        sys.exit(1)
