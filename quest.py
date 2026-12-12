"""Командная строка Renga Security Quest."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import sys
from zipfile import ZipFile

from audit import (Refusal, audit, copy_checked, file_hash, fix,
                   read_pair, require, restore, validate, verify_model)
from renga import connect

ROOT = Path(__file__).resolve().parent
ORIGINAL = ROOT / "input/security_audit_model.rnp"
KEY = ROOT / "input/answer_key.json"
WORK = ROOT / "work/security_audit_model.rnp"
ORIGINAL_SHA = "f6699bf029dc52982649f67c0d0dd0e3ef1dfde2417e89a3a045febcdf10f2c6"


def logger(path):
    path.parent.mkdir(parents=True, exist_ok=True)

    def log(message):
        with path.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now().astimezone().isoformat(timespec='seconds')} {message}\n")
        print(message)
    return log


def check_file(path, log):
    require(file_hash(path) == ORIGINAL_SHA, "Файл отличается от оригинала Khakaton.zip")
    with ZipFile(path) as z:
        require(z.testzip() is None and "project.dat" in z.namelist(), "Повреждён контейнер RNP")
        log(z.read("metadata").decode().strip().splitlines()[-1])
    log("Проверены SHA-256 и CRC исходной модели. " + ORIGINAL_SHA)


def prepare(log):
    check_file(ORIGINAL, log)
    WORK.parent.mkdir(exist_ok=True)
    if not WORK.exists():
        copy_checked(ORIGINAL, WORK, ORIGINAL_SHA)
    else:
        require(file_hash(WORK) == ORIGINAL_SHA, "Рабочая копия уже изменена. Перезапись отменена.")
    log(f"Откройте в Renga файл {WORK}")


def compare(report, log):
    key = json.loads(KEY.read_text(encoding="utf-8-sig"))
    validate(key)
    for section in key:
        require(sorted(report[section], key=lambda x: x["id"]) ==
                sorted(key[section], key=lambda x: x["id"]), "Расхождение с эталоном " + section)
    log("Оба раздела совпали с answer_key.json.")


def run(args, log):
    cmd, folder = args.command, args.out
    if cmd == "prepare":
        return prepare(log)
    if cmd == "original":
        return check_file(args.file or ORIGINAL, log)
    if cmd == "restore":
        require(args.file is not None, "Укажите --file и путь к копии")
        return log("Восстановлено в отдельный файл " + str(restore(args.file)))
    if cmd in ("verify", "compare", "check", "after", "fix"):
        report = read_pair(folder, "report")
        log("SHA-256, каноническая форма и схема JSON проверены.")
        if cmd == "verify":
            return
        if cmd == "compare":
            return compare(report, log)
    model = connect()
    log(f"Renga {model.app.VersionS}, проект {model.source!r}")
    if cmd == "audit":
        audit(model, folder, log)
    elif cmd == "fix":
        if ORIGINAL.exists() and Path(model.source).is_file():
            require(not Path(model.source).samefile(ORIGINAL), "Откройте рабочую копию из work.")
        if fix(model, folder, log):
            log("Изменения применены в Renga. Проверьте результат и сохраните проект Ctrl+S.")
    else:
        verify_model(model, folder, report, log, after=cmd == "after")
        if cmd == "after":
            after = audit(model, folder / "after", log)
            old_count = len(report["vulnerable_objects"])
            new_count = len(after["vulnerable_objects"])
            log(f"Нарушений до исправления — {old_count}, после — {new_count}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices="prepare original audit verify compare check fix after restore".split())
    parser.add_argument("--out", type=Path, help="Каталог отчёта и лога")
    parser.add_argument("--file", type=Path, help="Файл для original или restore")
    args = parser.parse_args(argv)
    args.out = (args.out or ROOT / "results").resolve()
    log = None
    try:
        log = logger(args.out / "audit.log")
        log("Команда " + args.command)
        run(args, log)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        msg = str(exc) if isinstance(exc, Refusal) else f"Ошибка {type(exc).__name__} {exc}"
        try:
            (log or print)(msg)
        except OSError:
            print(msg, file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    sys.exit(main())
