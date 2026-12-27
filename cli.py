from __future__ import annotations

import sys
import os
import json
import shutil
import zipfile
import argparse
import tempfile

import ffmpeg
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

# ── Форматы ────────────────────────────────────────────────────────────────────
HEADER_V1 = b"CORNFORMATv1----"     # legacy: AES-CFB, без MAC
HEADER_V2 = b"---CORNFORMAT-v2---"  # current: AES-256-GCM (AEAD)

# Размеры полей v2
_SALT_LEN = 32   # 256-bit salt
_NONCE_LEN = 12  # 96-bit nonce (GCM standard)
_TAG_LEN = 16    # 128-bit GCM tag (встроен в ciphertext через AESGCM)

# Размеры полей v1 (для обратной совместимости)
_V1_SALT_LEN = 16
_V1_IV_LEN = 16

PLAYLIST_JSON = "playlist.json"

version = "v2.1.0"

DEFAULT_PASSWORD = "default_empty_password"


# ── Утилиты ────────────────────────────────────────────────────────────────────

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


def _ensure_dir(path: str) -> None:
    """Создаёт родительские директории для пути, если они не существуют."""
    out_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(out_dir, exist_ok=True)


def _derive_key(password: str, salt: bytes, key_len: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_len,
        salt=salt,
        iterations=600_000,  # OWASP 2023 minimum для SHA-256
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# ── V2: шифрование (AES-256-GCM) ───────────────────────────────────────────────

def create_aev_v2(mp4_path: str, output_path: str, password: str) -> str:
    """
    Шифрует MP4 → .aev (формат v2, AES-256-GCM).
    Структура файла:
        HEADER_V2 | salt(32) | nonce(12) | ciphertext+tag
    """
    password = _resolve_password(password)

    if not os.path.isfile(mp4_path):
        raise FileNotFoundError(f"Файл не найден: {mp4_path}")

    _ensure_dir(output_path)

    salt = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    with open(mp4_path, "rb") as f:
        plaintext = f.read()

    # AESGCM.encrypt возвращает ciphertext || tag (16 байт)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(HEADER_V2)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext_with_tag)

    return output_path


def decrypt_aev_v2(aev_path: str, output_path: str, password: str) -> str:
    """Расшифровывает .aev (формат v2) → MP4."""
    password = _resolve_password(password)

    if not os.path.isfile(aev_path):
        raise FileNotFoundError(f"Файл не найден: {aev_path}")

    _ensure_dir(output_path)

    with open(aev_path, "rb") as f:
        header = f.read(len(HEADER_V2))
        if header != HEADER_V2:
            raise ValueError("Неверный заголовок v2.")

        salt = f.read(_SALT_LEN)
        nonce = f.read(_NONCE_LEN)

        if len(salt) != _SALT_LEN or len(nonce) != _NONCE_LEN:
            raise ValueError(
                f"Файл повреждён: ожидалось salt={_SALT_LEN} байт, "
                f"nonce={_NONCE_LEN} байт; получено {len(salt)} и {len(nonce)}."
            )

        ciphertext_with_tag = f.read()

    if len(ciphertext_with_tag) < _TAG_LEN:
        raise ValueError("Файл повреждён: ciphertext слишком короткий.")

    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    except InvalidTag:
        # Неверный пароль и повреждение выглядят одинаково
        raise ValueError(
            "Расшифровка не удалась: неверный пароль или файл был изменён."
        )

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return output_path


# ── V1 legacy: только расшифровка (AES-CFB, без MAC) ───────────────────────────

def decrypt_aev_v1_legacy(aev_path: str, output_path: str, password: str) -> str:
    """
    Расшифровывает файл старого формата v1 (AES-256-CFB, без MAC).
    Целостность данных НЕ гарантируется.
    """
    print(
        "\033[33mWarning:\033[0m Файл в устаревшем формате v1 (AES-CFB без MAC). "
        "Подлинность данных НЕ проверяется. Рекомендуется перешифровать в v2."
    )

    _ensure_dir(output_path)
    password = _resolve_password(password)

    with open(aev_path, "rb") as f:
        f.read(len(HEADER_V1))  # пропустить заголовок

        salt = f.read(_V1_SALT_LEN)
        iv = f.read(_V1_IV_LEN)

        if len(salt) != _V1_SALT_LEN or len(iv) != _V1_IV_LEN:
            raise ValueError(
                f"Файл v1 повреждён: ожидалось salt={_V1_SALT_LEN}, "
                f"iv={_V1_IV_LEN}; получено {len(salt)} и {len(iv)}."
            )

        encrypted_data = f.read()

    if not encrypted_data:
        raise ValueError("Файл v1 повреждён: отсутствуют зашифрованные данные.")

    key = _derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    dec = cipher.decryptor()

    with open(output_path, "wb") as f:
        f.write(dec.update(encrypted_data) + dec.finalize())

    return output_path


# ── Диспетчер расшифровки (автоопределение версии) ──────────────────────────────

def decrypt_aev(aev_path: str, output_path: str, password: str) -> str:
    """Определяет формат (v1 / v2) по заголовку и вызывает нужный декриптор."""
    if not os.path.isfile(aev_path):
        raise FileNotFoundError(f"Файл не найден: {aev_path}")

    with open(aev_path, "rb") as f:
        peeked = f.read(max(len(HEADER_V1), len(HEADER_V2)))

    if peeked[:len(HEADER_V2)] == HEADER_V2:
        return decrypt_aev_v2(aev_path, output_path, password)

    if peeked[:len(HEADER_V1)] == HEADER_V1:
        return decrypt_aev_v1_legacy(aev_path, output_path, password)

    raise ValueError(
        "Неизвестный формат файла. Ожидался заголовок CORNFORMATv1 или ---CORNFORMAT-v2---."
    )


# ── Высокоуровневое шифрование MP4 (с FFmpeg или без) ──────────────────────────

def encrypt_mp4(input_path: str, output_path: str, password: str,
                no_convert: bool = False) -> str:
    """MP4 → (FFmpeg re-encode, опционально) → .aev v2."""
    temp_mp4_path: str | None = None
    try:
        target_mp4 = input_path

        if not no_convert:
            # Закрываем дескриптор сразу, чтобы ffmpeg мог открыть файл на Windows
            tmp_fd, temp_mp4_path = tempfile.mkstemp(suffix=".mp4")
            os.close(tmp_fd)

            print(f"Processing video with FFmpeg: {os.path.basename(input_path)}")
            (
                ffmpeg
                .input(input_path)
                .output(temp_mp4_path, vcodec="libx264", acodec="aac")
                .overwrite_output()
                .run(quiet=True)
            )
            target_mp4 = temp_mp4_path

        return create_aev_v2(target_mp4, output_path, password)
    finally:
        if temp_mp4_path and os.path.exists(temp_mp4_path):
            os.remove(temp_mp4_path)


# ── Плейлисты (zip с .aev + playlist.json) ─────────────────────────────────────

def create_playlist(zip_path: str, inputs: list[str], password: str = "",
                    name: str | None = None, embed_password: bool = False,
                    no_convert: bool = False) -> str:
    """
    Создаёт zip-плейлист.
      .mp4 в inputs → шифруется паролем `password` в .aev v2
      .aev в inputs → кладётся как есть
    embed_password=True → пароль записывается в playlist.json (открытым текстом!).
    """
    if not inputs:
        raise ValueError("Не указаны файлы для плейлиста (-f).")

    for src in inputs:
        if not os.path.isfile(src):
            raise FileNotFoundError(f"Файл не найден: {src}")

    _ensure_dir(zip_path)
    if name is None:
        name = os.path.splitext(os.path.basename(zip_path))[0]

    try:
        with tempfile.TemporaryDirectory() as tmp, \
                zipfile.ZipFile(zip_path, "w") as zf:
            entries = []
            seen: set[str] = set()

            for src in inputs:
                stem, ext = os.path.splitext(os.path.basename(src))
                ext = ext.lower()
                aev_name = stem + ".aev"

                if aev_name.lower() in seen:
                    raise ValueError(f"Дублирующееся имя в плейлисте: {aev_name}")
                seen.add(aev_name.lower())

                if ext == ".mp4":
                    aev_path = os.path.join(tmp, aev_name)
                    encrypt_mp4(src, aev_path, password, no_convert)
                elif ext == ".aev":
                    aev_path = src
                else:
                    raise ValueError(f"Неподдерживаемый тип файла: {src}")

                # Зашифрованные данные не сжимаются — храним без сжатия
                zf.write(aev_path, aev_name, compress_type=zipfile.ZIP_STORED)

                entry = {"filename": aev_name}
                if embed_password:
                    entry["password"] = password
                entries.append(entry)
                print(f"  + {aev_name}")

            meta = {"name": name, "files": entries}
            zf.writestr(
                PLAYLIST_JSON,
                json.dumps(meta, ensure_ascii=False, indent=2),
                compress_type=zipfile.ZIP_DEFLATED,
            )
    except BaseException:
        if os.path.exists(zip_path):
            os.remove(zip_path)  # не оставляем недописанный архив
        raise

    return zip_path


def process_playlist(zip_path: str, output_dir: str | None = None,
                     fallback_password: str = "") -> int:
    """
    Обрабатывает zip-плейлист: внутри .aev файлы и playlist.json вида
        {"name": "...", "files": [{"filename": "a.aev", "password": "..."}]}

    output_dir=None → только показать содержимое.
    Иначе расшифровать каждый файл в <output_dir>/<имя>.mp4.
    Пароль берётся из записи; если его нет — из fallback_password (-p).
    Возвращает количество ошибок.
    """
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Файл не найден: {zip_path}")
    if not zipfile.is_zipfile(zip_path):
        raise ValueError("Файл не является zip-архивом.")

    errors = 0

    with zipfile.ZipFile(zip_path) as zf:
        # Индексы: полный путь и basename (регистр не важен)
        by_path: dict[str, zipfile.ZipInfo] = {}
        by_base: dict[str, zipfile.ZipInfo] = {}
        for info in zf.infolist():
            if info.is_dir():
                continue
            by_path[info.filename.lower()] = info
            by_base.setdefault(os.path.basename(info.filename).lower(), info)

        meta_info = by_path.get(PLAYLIST_JSON) or by_base.get(PLAYLIST_JSON)
        if meta_info is None:
            raise ValueError(f"В архиве нет {PLAYLIST_JSON}.")

        try:
            meta = json.loads(zf.read(meta_info).decode("utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"{PLAYLIST_JSON} повреждён: {e}")

        files = meta.get("files") if isinstance(meta, dict) else None
        if not isinstance(files, list):
            raise ValueError(f'В {PLAYLIST_JSON} нет списка "files".')

        name = meta.get("name", os.path.splitext(os.path.basename(zip_path))[0])
        print(f"Playlist: \033[36m{name}\033[0m ({len(files)} files)")

        for idx, entry in enumerate(files, 1):
            filename = entry.get("filename") if isinstance(entry, dict) else None
            if not filename:
                print(f"  {idx}. \033[31mОшибка:\033[0m запись без filename")
                errors += 1
                continue

            info = by_path.get(filename.lower()) or by_base.get(
                os.path.basename(filename).lower()
            )
            has_pw = bool(entry.get("password"))

            if info is None:
                print(f"  {idx}. {filename} — \033[31mне найден в архиве\033[0m")
                errors += 1
                continue

            if output_dir is None:
                print(f"  {idx}. {filename} ({info.file_size} bytes, "
                      f"password: {'yes' if has_pw else 'no'})")
                continue

            # Безопасное имя: только basename (защита от zip-slip)
            stem = os.path.splitext(os.path.basename(filename))[0]
            out_path = os.path.join(output_dir, stem + ".mp4")
            password = entry.get("password") or fallback_password

            tmp_fd, tmp_aev = tempfile.mkstemp(suffix=".aev")
            os.close(tmp_fd)
            try:
                with zf.open(info) as src, open(tmp_aev, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                decrypt_aev(tmp_aev, out_path, password)
                print(f"  {idx}. {filename} → \033[32m{out_path}\033[0m")
            except Exception as e:
                print(f"  {idx}. {filename} — \033[31mошибка: {e}\033[0m")
                if os.path.exists(out_path):
                    os.remove(out_path)
                errors += 1
            finally:
                if os.path.exists(tmp_aev):
                    os.remove(tmp_aev)

    return errors


# ── CLI ────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="AevProcessor",
        add_help=False,
    )
    parser.add_argument("-p", "--password", type=str, default="", help="Password")
    parser.add_argument("-i", "--input", type=str, required=False, help="Input file path")
    parser.add_argument("-o", "--output", type=str, required=False, help="Output file path")
    parser.add_argument("-n", "--no-convert", action="store_true", help="Skip FFmpeg conversion")
    parser.add_argument("-l", "--list", type=str, metavar="PLAYLIST_ZIP",
                        help="Process a playlist zip (list, or decrypt with -o <dir>)")
    parser.add_argument("-c", "--create-playlist", type=str, metavar="PLAYLIST_ZIP",
                        help="Create a playlist zip from files given with -f")
    parser.add_argument("-f", "--files", nargs="+", metavar="FILE",
                        help="Input .mp4/.aev files for --create-playlist")
    parser.add_argument("--name", type=str, default=None, help="Playlist name")
    parser.add_argument("--embed-password", action="store_true",
                        help="Store the password in playlist.json (plain text!)")
    parser.add_argument("-h", "--help", action="store_true", help="Output help")
    parser.add_argument("-v", "--version", action="store_true", help="Show the current version")

    help_text = f"""
Usage:
  python cli.py -i <input_file> -p <password> -o <output_file>
  python cli.py -l <playlist.zip> [-p <password>] [-o <output_dir>]
  python cli.py -c <playlist.zip> -f <file1> <file2> ... -p <password> [--embed-password]

Options:
  -p, --password         Password for encryption/decryption (required for v2).
  -i, --input            Input file path.
  -o, --output           Output file path (or output directory for -l).
  -n, --no-convert       Don't convert through FFmpeg.
  -l, --list             Playlist .zip (with playlist.json).
                         Without -o: show contents.
                         With -o <dir>: decrypt all videos into <dir>.
  -c, --create-playlist  Create a playlist .zip from the files given with -f.
  -f, --files            .mp4 (encrypted on the fly) or .aev (added as is).
      --name             Playlist name (default: zip file name).
      --embed-password   Write the password into playlist.json (plain text!).
                         Without it, pass -p when opening the playlist.
  -h, --help             Show this message.
  -v, --version          Show the current version ({version}).

Formats:
  .mp4 → .aev   Encrypt (always writes v2 format: AES-256-GCM).
  .aev → .mp4   Decrypt (auto-detects v1 legacy or v2).

Examples:
  python cli.py -i input.mp4 -p "s3cr3t" -o output.aev
  python cli.py -i output.aev -p "s3cr3t" -o restored.mp4
  python cli.py -c playlist.zip -f a.mp4 b.mp4 -p "s3cr3t" --name "My playlist"
  python cli.py -l playlist.zip
  python cli.py -l playlist.zip -p "s3cr3t" -o ./videos

\033[33mWarning:\033[0m If no password is given, a default one is used — the file is NOT protected!
\033[33mWarning:\033[0m FFmpeg is REQUIRED for video conversion (unless -n is used).
\033[33mWarning:\033[0m v1 files lack authentication — integrity is not verified on decrypt.
\033[33mWarning:\033[0m --embed-password stores the password in plain text inside the archive.
"""

    args = parser.parse_args()

    if args.version:
        print(version)
        sys.exit(0)

    if args.help:
        print(help_text)
        sys.exit(0)

    # ── РЕЖИМ 3: Открыть плейлист (список / расшифровка) ───────────────────────
    if args.list:
        try:
            errors = process_playlist(args.list, args.output, args.password)
        except (ValueError, FileNotFoundError, zipfile.BadZipFile) as e:
            print(f"\033[31mPlaylist Error:\033[0m {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)

        if errors:
            print(f"\033[33mЗавершено с ошибками:\033[0m {errors}")
            sys.exit(1)
        if args.output:
            print("\033[32mSuccess:\033[0m Плейлист расшифрован.")
        sys.exit(0)

    # ── РЕЖИМ 4: Создать плейлист ──────────────────────────────────────────────
    if args.create_playlist:
        try:
            print(f"Creating playlist: {args.create_playlist}")
            create_playlist(
                args.create_playlist,
                args.files or [],
                args.password,
                name=args.name,
                embed_password=args.embed_password,
                no_convert=args.no_convert,
            )
            print(f"\033[32mSuccess:\033[0m Плейлист создан → {args.create_playlist}")
        except ffmpeg.Error as e:
            print(f"\033[31mFFmpeg Error:\033[0m {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)
        sys.exit(0)

    if not args.input or not args.output:
        print(help_text)
        sys.exit(0)

    input_file = args.input
    output_file = args.output
    password = args.password
    no_convert = args.no_convert

    # ── РЕЖИМ 1: Шифрование (MP4 → AEV v2) ─────────────────────────────────────
    if input_file.lower().endswith(".mp4") and output_file.lower().endswith(".aev"):
        try:
            encrypt_mp4(input_file, output_file, password, no_convert)
            print(f"\033[32mSuccess:\033[0m Файл зашифрован (v2) → {output_file}")
        except ffmpeg.Error as e:
            print(f"\033[31mFFmpeg Error:\033[0m {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\033[31mError:\033[0m {e}")
            sys.exit(1)

    # ── РЕЖИМ 2: Расшифровка (AEV → MP4, автодетект v1/v2) ─────────────────────
    elif input_file.lower().endswith(".aev") and output_file.lower().endswith(".mp4"):
        try:
            decrypt_aev(input_file, output_file, password)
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
            "Используйте .mp4 → .aev или .aev → .mp4."
        )
        sys.exit(1)


if __name__ == "__main__":
    main()