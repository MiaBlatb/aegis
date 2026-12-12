"""Доступ только к открытому локальному проекту через Renga Automation."""
from pathlib import Path
from uuid import uuid4

from audit import AES, SEC, ENC, TOP, Refusal, missing, require

STRING = 2  # Renga.PropertyType_String


def connect():
    try:
        from win32com.client import GetActiveObject
        from pywintypes import com_error
    except ImportError as exc:
        raise Refusal("Нужен pywin32. Установите зависимости по инструкции в README.md.") from exc
    for name in ("Renga.Application.1", "Renga.Application"):
        try:
            app = GetActiveObject(name)
        except com_error:
            continue
        require(app.HasProject(), "В Renga нет открытого проекта.")
        return Renga(app.Project, app)
    raise Refusal("Нет подключения к Renga. Откройте один экземпляр Renga с проектом .rnp.")


class Renga:
    def __init__(self, project, app=None):
        require(project is not None, "Проект не открыт.")
        self.project, self.app = project, app
        self.source = project.FilePath if project.HasFile() else "<несохранённый проект>"

    def properties(self):
        manager = self.project.PropertyManager
        candidates = {}
        for n in range(manager.PropertyCount):
            guid = manager.GetPropertyIdS(n)
            name = manager.GetPropertyNameS(guid)
            if name in (SEC, ENC):
                require(manager.GetPropertyTypeS(guid) == STRING, "Нужна строка " + name)
                candidates.setdefault(name, []).append(guid)
        ids = {}
        for name, keys in candidates.items():
            if len(keys) == 1:
                ids[name] = keys[0]
                continue
            # В RNP могут остаться незаполненные одноимённые определения.
            # При нескольких источниках данных выбирать по порядку нельзя.
            used = set()
            items = self.project.Model.GetObjects()
            for n in range(items.Count):
                props = items.GetByIndex(n).GetProperties()
                for guid in keys:
                    if props.ContainsS(guid) and props.GetS(guid).HasValue():
                        used.add(guid)
            require(len(used) == 1, "Неоднозначное свойство " + name)
            ids[name] = used.pop()
        return ids

    @staticmethod
    def row(obj, ids):
        row = {"id": obj.Id, "name": obj.Name or "", "uid": obj.UniqueIdS,
               "kind": obj.ObjectTypeS}
        props = obj.GetProperties()
        for key, guid in ids.items():
            if props.ContainsS(guid):
                prop = props.GetS(guid)
                row[key] = prop.GetStringValue() if prop.HasValue() else None
        return row

    def scan(self):
        ids = self.properties()
        items = self.project.Model.GetObjects()
        result = {}
        for n in range(items.Count):
            row = self.row(items.GetByIndex(n), ids)
            require(row["id"] not in result, "Повторяющийся ID в модели")
            result[row["id"]] = row
        return result

    def saved_path(self):
        p = self.project
        require(p.HasFile() and p.FilePath == self.source, "Сначала сохраните проект и повторите аудит.")
        require(not p.HasUnsavedChanges(), "Сохраните изменения перед резервным копированием.")
        require(not p.HasActiveOperation(), "В Renga уже идёт операция.")
        path = Path(self.source)
        require(path.is_file() and path.suffix.lower() == ".rnp", "Нужен локальный файл .rnp.")
        return path

    def operation(self):
        return self.project.CreateOperation()

    def set_aes(self, i):
        p = self.project
        manager = p.PropertyManager
        ids = self.properties()
        obj = p.Model.GetObjects().GetById(i)
        row = self.row(obj, ids)
        require(row["id"] == i and row.get(SEC) == TOP and missing(row.get(ENC)),
                f"ID={i} уже не подходит для исправления")
        if ENC not in ids:
            guid = "{" + str(uuid4()).upper() + "}"
            manager.RegisterPropertyS(guid, ENC, STRING)
            ids[ENC] = guid
        guid = ids[ENC]
        kind = obj.ObjectTypeS
        if not manager.IsPropertyAssignedToTypeS(guid, kind):
            manager.AssignPropertyToTypeS(guid, kind)
        props = p.Model.GetObjects().GetById(i).GetProperties()
        require(props.ContainsS(guid), f"Свойство недоступно для ID={i}")
        prop = props.GetS(guid)
        require(not prop.HasValue() or missing(prop.GetStringValue()), "Статус изменился")
        prop.SetStringValue(AES)
        require(prop.HasValue() and prop.GetStringValue() == AES, f"Сбой записи ID={i}")
