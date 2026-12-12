"""Security Quest. Отчёт, контроль целостности, сравнение и исправление."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import hmac
import json
import os
import re
import shutil
import tempfile

SEC, ENC = "Security_Level", "Encryption_Status"
TOP, AES, ISSUE = "Top_Secret", "AES-256", "Missing Encryption"
ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"


class Refusal(Exception):
    """Контролируемый отказ до записи или после отката."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
        except BaseException:
            f.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def pairs(items):
    d = {}
    for k, v in items:
        require(k not in d, "Повторяющийся ключ JSON")
        d[k] = v
    return d


def validate(report):
    require(type(report) is dict and set(report) == {"top_secret", "vulnerable_objects"},
            "Неверные разделы отчёта")
    names = {}
    for key in ("top_secret", "vulnerable_objects"):
        seen = set()
        vulnerable = key == "vulnerable_objects"
        fields = {"id", "name", "issue"} if vulnerable else {"id", "name"}
        require(type(report[key]) is list, "Ожидается массив " + key)
        for row in report[key]:
            require(type(row) is dict and set(row) == fields, "Неверные поля " + key)
            i, name = row["id"], row["name"]
            require(type(i) is int and 0 < i <= 2147483647 and i not in seen,
                    "Недопустимый или повторный ID")
            seen.add(i)
            require(isinstance(name, str) and name.strip(), "Пустое имя в отчёте")
            if vulnerable:
                require(row["issue"] == ISSUE and names.get(i) == name,
                        "Неверный статус или связь с top_secret")
            else:
                names[i] = name


def read_pair(folder, stem):
    raw = (folder / (stem + ".json")).read_bytes()
    checksum = (folder / (stem + ".sha256")).read_bytes()
    error = ALERT if stem == "report" else "Изменён снимок модели"
    # Хешируются и проверяются те же байты, которые затем разбираются.
    require(hmac.compare_digest(digest(raw).encode("ascii"), checksum), error)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    if stem == "report":
        validate(data)
    require(canonical(data) == raw, error)
    return data


def save_pair(folder, stem, data):
    raw = canonical(data)
    write(folder / (stem + ".json"), raw)
    write(folder / (stem + ".sha256"), digest(raw).encode("ascii"))


def missing(value):
    return value is None or value.strip().casefold() in ("", "none")


def make_report(rows):
    secret, vulnerable = [], []
    for i, row in sorted(rows.items()):
        if row.get(SEC) != TOP:
            continue
        # Стандартное имя стены Renga зависит от языка интерфейса.
        # Исходное имя сохраняется в снимке модели.
        name = re.sub(r"^Wall: (\d+(?:[.,]\d+)?) mm$", r"Стена: \1 мм", row["name"] or "")
        item = {"id": i, "name": name if name and name.strip() else f"Object_{i}"}
        secret.append(item)
        if missing(row.get(ENC)):
            vulnerable.append(dict(item, issue=ISSUE))
    result = {"top_secret": secret, "vulnerable_objects": vulnerable}
    validate(result)
    return result


def audit(model, folder, log):
    rows = model.scan()
    report = make_report(rows)
    for row in report["top_secret"]:
        log(f'Top_Secret ID={row["id"]} {row["name"]!r}')
    if not any(SEC in r for r in rows.values()):
        log("Security_Level отсутствует на объектах модели.")
    save_pair(folder, "baseline", {"source": model.source, "objects": list(rows.values()),
                                   "report": digest(canonical(report))})
    save_pair(folder, "report", report)
    log(f'Всего {len(rows)}, Top_Secret {len(report["top_secret"])}, '
        f'без шифрования {len(report["vulnerable_objects"])}')
    log("SHA-256 " + digest(canonical(report)))
    return report


def baseline(folder, report, model):
    base = read_pair(folder, "baseline")
    require(base["source"] == model.source, "Открыт другой проект")
    before = {r["id"]: r for r in base["objects"]}
    require(base["report"] == digest(canonical(report)) and make_report(before) == report,
            "Снимок и отчёт не соответствуют друг другу")
    return before


def differences(before, now):
    for i in sorted(set(now) | set(before)):
        if i not in before:
            yield f"ID={i} добавлен объект"
        elif i not in now:
            yield f"ID={i} удалён объект"
        else:
            for k in sorted(set(before[i]) | set(now[i])):
                old, new = before[i], now[i]
                if (k in old, old.get(k)) != (k in new, new.get(k)):
                    yield f"ID={i} {k} {show(old,k)} → {show(new,k)}"


def show(row, k=ENC):
    if k not in row:
        return "<отсутствует>"
    if row[k] is None:
        return "<не задано>"
    return repr(row[k])


def expected(rows, ids):
    # В Renga свойство привязывается к типу. У соседей допустимо только
    # появление пустого контейнера, никогда не запись значения.
    kinds = {rows[i]["kind"] for i in ids if ENC not in rows[i]}
    result = {i: r.copy() for i, r in rows.items()}
    for i, r in result.items():
        if i in ids:
            r[ENC] = AES
        elif r["kind"] in kinds:
            r.setdefault(ENC, None)
    return result


def check_equal(before, now, log):
    changes = list(differences(before, now))
    for line in changes:
        log(line)
    require(not changes, "Обнаружены изменения модели. Проверьте их до нового аудита.")


def verify_model(model, folder, report, log, after=False):
    before = baseline(folder, report, model)
    if after:
        before = expected(before, {r["id"] for r in report["vulnerable_objects"]})
    check_equal(before, model.scan(), log)
    log("Состав модели и проверяемые свойства совпадают с ожидаемыми.")


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_checked(source, target, checksum):
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    require(file_hash(target) == checksum == file_hash(source), "Копия не прошла проверку")


def backup(path, folder):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest = folder / "backups" / stamp / path.name
    dest.parent.mkdir(parents=True, exist_ok=False)
    sha = file_hash(path)
    copy_checked(path, dest, sha)
    write(dest.with_suffix(dest.suffix + ".sha256"), sha.encode("ascii"))
    return dest


def restore(path):
    sha = path.with_suffix(path.suffix + ".sha256").read_bytes()
    require(file_hash(path).encode("ascii") == sha, "Резервная копия повреждена")
    restored = path.with_name(path.stem + "_restored" + path.suffix)
    copy_checked(path, restored, sha.decode("ascii"))
    return restored


def fix(model, folder, log):
    report = read_pair(folder, "report")
    before = baseline(folder, report, model)
    now = model.scan()
    for row in report["top_secret"]:
        i = row["id"]
        require(i in now and now[i].get(SEC) == TOP, f"ID={i} отсутствует или уже не Top_Secret")
    targets = {r["id"] for r in report["vulnerable_objects"]}
    done = {i for i in targets if now[i].get(ENC) == AES}
    check_equal(expected(before, done), now, log)
    for i in sorted(done):
        log(f"ID={i} {AES} → {AES} (пропуск)")
    todo = sorted(targets - done)
    if not todo:
        log("Изменений не требуется.")
        return 0
    require(all(missing(now[i].get(ENC)) for i in todo), "Статус уже заполнен")
    path = model.saved_path()
    dest = backup(path, folder)
    log(f"Резервная копия {dest}")
    require(model.saved_path() == path and file_hash(path) == file_hash(dest),
            "Файл изменился при копировании")
    require(read_pair(folder, "report") == report, "Отчёт изменился")
    op = model.operation()
    op.Start()
    try:
        check_equal(now, model.scan(), log)
        for i in todo:
            log(f"ПЛАН ID={i} {show(now[i])} → {AES}")
            model.set_aes(i)
        check_equal(expected(now, todo), model.scan(), log)
        op.Apply()
    except BaseException:
        try:
            op.Rollback()
        except Exception as exc:
            raise Refusal(f"Не удалось подтвердить откат. Проверьте копию {dest}") from exc
        log("ROLLBACK. Операция отменена.")
        raise
    for i in todo:
        log(f"APPLY ID={i} {show(now[i])} → {AES}")
    log(f"Применено изменений: {len(todo)}")
    return len(todo)
