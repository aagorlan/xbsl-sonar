"""Ожидаемое число находок до и после замены одного идентификатора."""
from pathlib import Path
import re

import pytest

from audit_identifiers import measure, probes
from xbsl_sonar import data


@pytest.fixture(scope="session")
def index(tmp_path_factory):
    return data.build(Path(__file__).parent.resolve() / "help", tmp_path_factory.mktemp("index"))


@pytest.mark.parametrize("code,old,new,files", list(probes()), ids=[p[0] for p in probes()])
def test_rename(tmp_path, index, code, old, new, files):
    def rename(text):
        return re.sub(rf"\b{old}\b", new, text)

    renamed = {name: rename(body) for name, body in files.items()}
    assert files != renamed
    before = measure(tmp_path, index, code, "before", files)
    after = measure(tmp_path, index, code, "after", renamed)
    if code in {"23", "28"}:
        # В этих примерах нейтральное имя теряет единственный признак секрета или роли.
        assert (len(before), len(after)) == (1, 0)
        return
    assert len(before) == (0 if code in {"14", "16", "18", "21", "22", "24", "25"} else 1)
    assert sorted((path, line, rename(msg)) for path, line, msg in before) == after
    if code == "08":
        assert "размера и типа" in before[0][2]


def test_received_field_across_methods(tmp_path, index):
    for field in ("Пакет", "Содержимое"):
        rows = measure(tmp_path, index, "12", field, {"Вход.xbsl": f"""
метод Принять(Вход: HttpСервисЗапрос)
    знч Посылка = новый Конверт(
        {field} = Вход.Тело.ПрочитатьКакСтроку())
    Разобрать(Посылка)
;
метод Разобрать(Аргумент: Конверт)
    знч Карта = СериализацияJson.ПрочитатьОбъект(Аргумент.{field}, Тип<Соответствие<Строка, Объект>>)
    возврат Карта.Получить("id") как Строка
;
метод Настройки(Аргумент: ЛокальныеДанные)
    знч Карта = СериализацияJson.ПрочитатьОбъект(Аргумент.{field}, Тип<Соответствие<Строка, Объект>>)
    возврат Карта.Получить("id") как Строка
;
"""})
        assert [line for _, line, _ in rows] == [8]


def test_dynamic_query_and_client_builder(tmp_path, index):
    files = {"Вызовы.xbsl": """метод Проверить()
    знч Источник = новый ПроизвольныйЗапрос("ВЫБРАТЬ 1")
    возврат Источник.Выполнить().Пусто()
;
метод Скачать()
    знч Клиент = КлиентHttp
        .САутентификацией(Настройка())
        .СоздатьЗапрос("GET", Адрес)
    возврат Клиент.Выполнить()
;
"""}
    for code, line in (("14", 3), ("25", 9)):
        assert [row[1] for row in measure(tmp_path, index, code, "calls", files)] == [line]


def test_enum_from_metadata(tmp_path, index):
    files = {"Категория.yaml": "ВидЭлемента: Перечисление\nИмя: Категория\n",
             "Вход.xbsl": """метод Проверить(Параметр: Строка)
    возврат Категория.Токен == Параметр
;
"""}
    assert not measure(tmp_path, index, "27", "enum", files)


def test_index_uses_owner_and_alias(tmp_path, index):
    schema = """ВидЭлемента: Справочник
Имя: Товары
Индексы:
    -
        Имя: ПоЦене
        Поля:
            - Цена
"""
    for table, count in (("Товары", 0), ("Услуги", 1)):
        rows = measure(tmp_path, index, "20", table, {
            "Товары.yaml": schema,
            "Цены.xbql": f"ВЫБРАТЬ Т.Цена ИЗ {table} КАК Т",
        })
        assert len(rows) == count


def test_record_set_tracks_operations_not_variable_name(tmp_path, index):
    for name in ("НаборЗаписей", "Коллекция"):
        rows = measure(tmp_path, index, "21", name, {
            "Форма.yaml": "ВидЭлемента: КомпонентИнтерфейса\nИмя: Форма\n",
            "Форма.xbsl": f"""метод Обновить()
    знч {name} = новый Сведения.НаборЗаписей()
    {name}.Прочитать()
    если {name}.Пусто()
        возврат
    ;
    {name}.Записать()
;
"""})
        assert [row[1] for row in rows] == [2, 3, 7]
