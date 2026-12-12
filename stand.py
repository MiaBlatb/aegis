"""Минимальный двойник интерфейсов Renga для тестов без COM."""
from copy import deepcopy
from pathlib import Path
from audit import SEC, ENC, TOP, AES, require, canonical, write
from renga import Renga


def fixture():
    # Независимые тестовые значения. Два несекретных объекта проверяют фильтр.
    return {i: {"id": i, "uid": f"test-{i}", "kind": "wall",
                "name": "Стена: 200.00 мм", SEC: level, ENC: value}
            for i, level, value in [
                (100016, TOP, "None"), (100017, TOP, "None"),
                (100018, "Confidential", "None"), (100019, TOP, AES),
                (100020, "Public", AES), (100021, TOP, AES)]}


class Property:
    def __init__(self, obj, key):
        self.obj, self.key = obj, key

    def HasValue(self):
        return self.obj.row[self.key] is not None

    def GetStringValue(self):
        return self.obj.row[self.key]

    def SetStringValue(self, value):
        p = self.obj.project
        require(p.active and self.key == ENC, "Недопустимая запись")
        if p.fail == self.obj.Id:
            raise RuntimeError("Имитированный сбой записи")
        self.obj.row[self.key] = value


class Object:
    def __init__(self, project, row):
        self.project, self.row = project, row
        self.Id, self.Name = row["id"], row["name"]
        self.UniqueIdS, self.ObjectTypeS = row["uid"], row["kind"]

    def GetProperties(self):
        return self

    def ContainsS(self, key):
        return self.project.names[key] in self.row

    def GetS(self, key):
        return Property(self, self.project.names[key])


class Project:
    def __init__(self, path, rows=None):
        self.FilePath = str(path)
        self.rows = fixture() if rows is None else deepcopy(rows)
        self.names = {k: k for k in (SEC, ENC) if any(k in r for r in self.rows.values())}
        self.Model = self.PropertyManager = self
        self.active = self.dirty = False
        self.commits = self.rollbacks = 0
        self.fail = None
        write(Path(path), canonical(list(self.rows.values())))

    def HasFile(self):
        return True

    def HasUnsavedChanges(self):
        return self.dirty

    def HasActiveOperation(self):
        return self.active

    @property
    def PropertyCount(self):
        return len(self.names)

    def GetPropertyIdS(self, n):
        return list(self.names)[n]

    def GetPropertyNameS(self, guid):
        return self.names[guid]

    def GetPropertyTypeS(self, guid):
        return 2

    def RegisterPropertyS(self, guid, name, code):
        require(self.active and code == 2, "Нужна транзакция и строка")
        self.names[guid] = name

    def IsPropertyAssignedToTypeS(self, guid, kind):
        return any(self.names[guid] in r for r in self.rows.values() if r["kind"] == kind)

    def AssignPropertyToTypeS(self, guid, kind):
        require(self.active, "Нет операции")
        for row in self.rows.values():
            if row["kind"] == kind:
                row.setdefault(self.names[guid], None)

    def GetObjects(self):
        return self

    @property
    def Count(self):
        return len(self.rows)

    def GetByIndex(self, n):
        return Object(self, list(self.rows.values())[n])

    def GetById(self, i):
        return Object(self, self.rows[i])

    def CreateOperation(self):
        return self

    def Start(self):
        require(not self.active, "Операция уже начата")
        self.old = deepcopy((self.rows, self.names))
        self.active = True

    def Apply(self):
        require(self.active, "Операция не начата")
        self.commits += 1
        self.active, self.dirty = False, True
        write(Path(self.FilePath), canonical(list(self.rows.values())))

    def Rollback(self):
        require(self.active, "Операция не начата")
        self.rows, self.names = self.old
        self.rollbacks += 1
        self.active = False


class Stand(Renga):
    def saved_path(self):
        require(not self.project.HasUnsavedChanges(), "Сначала сохраните изменения")
        return Path(self.source)


def stand(folder, rows=None):
    return Stand(Project(folder / "stand.json", rows))
