import sys
import os
import argparse
import ffmpeg
import tempfile
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature, InvalidTag

# ── Форматы ────────────────────────────────────────────────────────────────────
HEADER_V1 = b"CORNFORMATv1----"   # legacy: AES-CFB, без MAC
HEADER_V2 = b"---CORNFORMAT-v2---"  # current: AES-256-GCM (AEAD)

# Размеры полей v2
_SALT_LEN  = 32   # 256-bit salt
_NONCE_LEN = 12   # 96-bit nonce (GCM standard)
_TAG_LEN   = 16   # 128-bit GCM tag (встроен в ciphertext через AESGCM)

# Размеры полей v1 (для обратной совместимости)
_V1_SALT_LEN = 16
_V1_IV_LEN   = 16

CHUNK_SIZE = 64 * 1024  # 64 KiB — для потоковой обработки v1 legacy decrypt

version = "v2.0.0"


# ── KDF ────────────────────────────────────────────────────────────────────────

DEFAULT_PASSWORD = "default_empty_password"


def _resolve_password(password: str) -> str:
    """Возвращает пароль; если пустой — использует дефолтный и печатает предупреждение."""
    if not password:
        print(
            "\033[33mWarning:\033[0m Пароль не указан. "
            f'Используется пароль по умолчанию ("{DEFAULT_PASSWORD}"). '
            "Файл не защищён от посторонних!"
        )
        return DEFAULT_PASSWORD
    return password


def _derive_key(password: str, salt: bytes, key_len: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_len,
        salt=salt,
        iterations=600_000,          # OWASP 2023 minimum для SHA-256
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# ── V2: шифрование (AES-256-GCM) ───────────────────────────────────────────────

def create_crn_v2(mp4_path: str, output_path: str, password: str) -> str:
    """
    Шифрует MP4 → .crn (формат v2, AES-256-GCM).
    Структура файла:
        HEADER_V2 | salt(32) | nonce(12) | ciphertext+tag
    """
    password = _resolve_password(password)

    if not os.path.isfile(mp4_path):
        raise FileNotFoundError(f"Файл не найден: {mp4_path}")

    _ensure_dir(output_path)

    salt  = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    key   = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    # Читаем и шифруем; AESGCM.encrypt возвращает ciphertext || tag (16 байт)
    with open(mp4_path, "rb") as f:
        plaintext = f.read()

    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(HEADER_V2)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext_with_tag)

    return output_path


def decrypt_crn_v2(crn_path: str, output_path: str, password: str) -> str:
    """
    Расшифровывает .crn (формат v2) → MP4.
    Бросает InvalidTag если пароль неверен или файл подменён.
    """
    password = _resolve_password(password)

    if not os.path.isfile(crn_path):
        raise FileNotFoundError(f"Файл не найден: {crn_path}")

    _ensure_dir(output_path)

    with open(crn_path, "rb") as f:
        header = f.read(len(HEADER_V2))
        if header != HEADER_V2:
            raise ValueError("Неверный заголовок v2.")

        salt  = f.read(_SALT_LEN)
        nonce = f.read(_NONCE_LEN)

        if len(salt) != _SALT_LEN or len(nonce) != _NONCE_LEN:
            raise ValueError(
                f"Файл повреждён: ожидалось salt={_SALT_LEN} байт, "
                f"nonce={_NONCE_LEN} байт; получено {len(salt)} и {len(nonce)}."
            )

        ciphertext_with_tag = f.read()

    if len(ciphertext_with_tag) < _TAG_LEN:
        raise ValueError("Файл повреждён: ciphertext слишком короткий.")

    key    = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    except InvalidTag:
        # Не раскрываем лишнего: неверный пароль и повреждение выглядят одинаково
        raise ValueError(
            "Расшифровка не удалась: неверный пароль или файл был изменён."
        )

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return output_path


# ── V1 legacy: только расшифровка (AES-CFB + HMAC отсутствует) ─────────────────

def decrypt_crn_v1_legacy(crn_path: str, output_path: str, password: str) -> str:
    """
    Расшифровывает файл старого формата v1 (AES-256-CFB, без MAC).
    Предупреждение: целостность данных НЕ гарантируется.
    """
    print(
        "\033[33mWarning:\033[0m Файл в устаревшем формате v1 (AES-CFB без MAC). "
        "Подлинность данных НЕ проверяется. Рекомендуется перешифровать в v2."
    )

    _ensure_dir(output_path)
    password = _resolve_password(password)

    with open(crn_path, "rb") as f:
        # Заголовок уже прочитан вызывающим — читаем остаток
        salt = f.read(_V1_SALT_LEN)
        iv   = f.read(_V1_IV_LEN)

        if len(salt) != _V1_SALT_LEN or len(iv) != _V1_IV_LEN:
            raise ValueError(
                f"Файл v1 повреждён: ожидалось salt={_V1_SALT_LEN}, "
                f"iv={_V1_IV_LEN}; получено {len(salt)} и {len(iv)}."
            )

        encrypted_data = f.read()

    if not encrypted_data:
        raise ValueError("Файл v1 повреждён: отсутствуют зашифрованные данные.")

    key    = _derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    dec    = cipher.decryptor()

    with open(output_path, "wb") as f:
        f.write(dec.update(encrypted_data) + dec.finalize())

    return output_path


# ── Диспетчер расшифровки (автоопределение версии) ──────────────────────────────

def decrypt_crn(crn_path: str, output_path: str, password: str) -> str:
    """
    Автоматически определяет формат (v1 / v2) по заголовку и вызывает нужный декриптор.
    """
    if not os.path.isfile(crn_path):
        raise FileNotFoundError(f"Файл не найден: {crn_path}")

    # Читаем максимально возможный заголовок (v2 длиннее v1)
    max_header = max(len(HEADER_V1), len(HEADER_V2))

    with open(crn_path, "rb") as f:
        peeked = f.read(max_header)

    if peeked[:len(HEADER_V2)] == HEADER_V2:
        return decrypt_crn_v2(crn_path, output_path, password)

    if peeked[:len(HEADER_V1)] == HEADER_V1:
        # Для v1 декриптор читает файл заново полностью — передаём путь
        # но нам нужно «перемотать» за заголовок. Проще открыть файл в legacy-функции
        # начиная с нужного смещения. Небольшой рефактор: передаём путь, функция
        # откроет файл сама и пропустит заголовок.
        return _decrypt_v1_from_path(crn_path, output_path, password)

    raise ValueError(
        "Неизвестный формат файла. Ожидался заголовок CORNFORMATv1 или ---CORNFORMAT-v2---."
    )


def _decrypt_v1_from_path(crn_path: str, output_path: str, password: str) -> str:
    """Вспомогательная: открывает файл v1, пропускает заголовок, вызывает legacy-декриптор."""
    print(
        "\033[33mWarning:\033[0m Файл в устаревшем формате v1 (AES-CFB без MAC). "
        "Подлинность данных НЕ проверяется. Рекомендуется перешифровать в v2."
    )

    _ensure_dir(output_path)
    password = _resolve_password(password)

    with open(crn_path, "rb") as f:
        f.read(len(HEADER_V1))   # пропустить заголовок

        salt = f.read(_V1_SALT_LEN)
        iv   = f.read(_V1_IV_LEN)

        if len(salt) != _V1_SALT_LEN or len(iv) != _V1_IV_LEN:
            raise ValueError(
                f"Файл v1 повреждён: ожидалось salt={_V1_SALT_LEN}, "
                f"iv={_V1_IV_LEN}; получено {len(salt)} и {len(iv)}."
            )

        encrypted_data = f.read()

    if not encrypted_data:
        raise ValueError("Файл v1 повреждён: отсутствуют зашифрованные данные.")

    key    = _derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    dec    = cipher.decryptor()

    with open(output_path, "wb") as f:
        f.write(dec.update(encrypted_data) + dec.finalize())

    return output_path


# ── Утилиты ────────────────────────────────────────────────────────────────────

def _ensure_dir(path: str) -> None:
    """Создаёт родительские директории для пути, если они не существуют."""
    out_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(out_dir, exist_ok=True)


# ── CLI ────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Corn Video Processor (CVP)",
        add_help=False,
    )
    parser.add_argument("-p", "--password",   type=str, default="",    help="Password")
    parser.add_argument("-i", "--input",      type=str, required=False, help="Input file path")
    parser.add_argument("-o", "--output",     type=str, required=False, help="Output file path")
    parser.add_argument("-n", "--no-convert", action="store_true",      help="Skip FFmpeg conversion")
    parser.add_argument("-h", "--help",       action="store_true",      help="Output help")
    parser.add_argument("-v", "--version",    action="store_true",      help="Show the current version")

    help_text = f"""
Usage:
  cvp -i <input_file> -p <password> -o <output_file>

Options:
  -p, --password    Password for encryption/decryption (required for v2).
  -i, --input       Input file path.
  -o, --output      Output file path.
  -n, --no-convert  Don't convert through FFmpeg.
  -h, --help        Show this message.
  -v, --version     Show the current version ({version}).

Formats:
  .mp4 → .crn   Encrypt (always writes v2 format: AES-256-GCM).
  .crn → .mp4   Decrypt (auto-detects v1 legacy or v2).

Examples:
  cvp -i input.mp4 -p "s3cr3t" -o output.crn
  cvp -i output.crn -p "s3cr3t" -o restored.mp4

\033[33mWarning:\033[0m If no password is given, a default one is used — the file is NOT protected!
\033[33mWarning:\033[0m FFmpeg is REQUIRED for video conversion (unless -n is used).
\033[33mWarning:\033[0m v1 files lack authentication — integrity is not verified on decrypt.
"""

    args = parser.parse_args()

    if args.help or not args.input or not args.output:
        print(help_text)
        sys.exit(0)

    if args.version:
        print(version)
        sys.exit(0)

    input_file  = args.input
    output_file = args.output
    password    = args.password
    no_convert  = args.no_convert

    # ── РЕЖИМ 1: Шифрование (MP4 → CRN v2) ─────────────────────────────────────
    if input_file.lower().endswith(".mp4") and output_file.lower().endswith(".crn"):
        temp_mp4_path: str | None = None

        try:
            target_mp4 = input_file

            if not no_convert:
                # Создаём временный файл и сразу закрываем дескриптор,
                # чтобы ffmpeg мог открыть его на Windows
                tmp_fd, temp_mp4_path = tempfile.mkstemp(suffix=".mp4")
                os.close(tmp_fd)

                print("Processing video with FFmpeg...")
                (
                    ffmpeg
                    .input(input_file)
                    .output(temp_mp4_path, vcodec="libx264", acodec="aac")
                    .overwrite_output()
                    .run(quiet=True)
                )
                target_mp4 = temp_mp4_path

            create_crn_v2(target_mp4, output_file, password)
            print(f"\033[32mSuccess:\033[0m Файл зашифрован (v2) → {output_file}")

        except ffmpeg.Error as e:
            print(f"\033[31mFFmpeg Error:\033[0m {e}")
            sys.exit(1)
        except ValueError as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)
        finally:
            if temp_mp4_path and os.path.exists(temp_mp4_path):
                os.remove(temp_mp4_path)

    # ── РЕЖИМ 2: Расшифровка (CRN → MP4, автодетект v1/v2) ─────────────────────
    elif input_file.lower().endswith(".crn") and output_file.lower().endswith(".mp4"):
        try:
            decrypt_crn(input_file, output_file, password)
            print(f"\033[32mSuccess:\033[0m Файл расшифрован → {output_file}")
        except ValueError as e:
            print(f"\033[31mDecryption Error:\033[0m {e}")
            sys.exit(1)
        except PermissionError as e:
            print(f"\033[31mAccess Denied:\033[0m {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)

    else:
        print(
            "\033[31mError:\033[0m Неподдерживаемая комбинация форматов. "
            "Используйте .mp4 → .crn или .crn → .mp4."
        )
        sys.exit(1)


if __name__ == "__main__":
    main()