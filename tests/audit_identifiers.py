"""Парная проверка ПР-08…28. Запуск из корня проекта после pip install -e '.[dev]'."""
import io
import json
import re
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from test_portability import CASES
from xbsl_sonar import cli, data


def example(code, text, module="Модуль"):
    """Сохранить парные метаданные исходного примера, если они есть."""
    key = module + ".xbsl"
    return {**{k: v for k, v in CASES[code][1].items() if k.endswith(".yaml")}, key: text}


def probes():
    upload = CASES["08"][1]
    yield "08", "ТипСодержимого", "Маркер", {
        **upload, "Модуль.xbsl": upload["Модуль.xbsl"].replace(
            "    знч Вложение", """    знч ТипСодержимого = ОперацияОтменена()
    если ТипСодержимого
        возврат
    ;
    знч Вложение""")}
    yield "09", "Архив", "архив", example("09", """@НаСервере @ДоступноСКлиента
метод УдалитьВсе(Список: Массив<Документы.Ссылка>)
    для Элемент из Список
        Архив.Удалить(Элемент)
    ;
;
""")
    yield "10", "Телеграм", "Канал", CASES["10"][1]
    yield "11", "МояЗапись", "Карточка", example("11", """метод Читать(МояЗапись: Данные.Запись)
    возврат КлиентHttp.ЗапросGet(МояЗапись.Путь).Выполнить()
;
""")
    yield "12", "ТелоЗапроса", "Пакет", example("12", """метод Читать(Источник: События.Объект)
    знч Карта = СериализацияJson.ПрочитатьОбъект(Источник.ТелоЗапроса, Тип<Соответствие<Строка, Объект>>)
    возврат Карта.Получить("id") как Строка
;
""")
    yield "13", "Результат", "Итог", CASES["13"][1]
    yield "14", "Выполнить", "Вычислить", example("14", """метод Список(Данные: Каталог.Объект)
    возврат Данные.Выполнить().Пусто()
;
""")
    yield "15", "Настройки", "Результат", CASES["15"][1]
    yield "16", "ПодключитьОбработчикТаймера", "Запомнить", {
        "Форма.xbsl": CASES["16"][1]["Форма.xbsl"].replace(
            "ПодключитьОбработчикТаймера(", "Панель.ПодключитьОбработчикТаймера(")}
    yield "17", "ЦветСостояния", "Оформление", CASES["17"][1]
    yield "18", "Фильтр", "Маска", example("18", """метод Подготовить()
    знч Маска = "%архив%"
;
метод Выбрать(Фильтр: Строка)
    возврат Запрос{ВЫБРАТЬ Т.Код ИЗ Т КАК Т ГДЕ Т.Код ПОДОБНО %Фильтр}.Выполнить()
;
""")
    yield "19", "Слова", "Части", CASES["19"][1]
    yield "20", "Стоимость", "Цена", {
        "Товары.yaml": """ВидЭлемента: Справочник
Имя: Товары
Индексы:
    -
        Имя: ПоЦене
        Поля:
            - Стоимость
Реквизиты:
    -
        Имя: Стоимость
        Тип: Число
""",
        "Расчет.xbsl": """метод Расчет()
    возврат Запрос{ВЫБРАТЬ Услуги.Цена ИЗ Услуги КАК Услуги}.Выполнить()
;
"""}
    yield "21", "НаборЗаписей", "Коллекция", example("21", """метод Вывести()
    знч НаборЗаписей = 1
;
""")
    yield "22", "Привилегированный", "Служебный", example("22", """метод Принять(Запрос: HttpСервисЗапрос)
    знч Макет = новый Оформление()
    Макет.Привилегированный()
;
""", "Сервис")
    yield "23", "ТокенСтатистики", "Значение", CASES["23"][1]
    yield "24", "Параметры", "Словарь", example("24", """метод Показать(Параметры: Соответствие<Строка, Строка>)
    ПерейтиПоСсылке(Параметры.Получить("next"))
;
""")
    yield "25", "КлиентHttp", "Исполнитель", example("25", """метод Пуск(КлиентHttp: Операция)
    КлиентHttp.Выполнить()
;
""")
    yield "26", "Отклик", "КлиентHttp", {
        k: v.replace("пер Ответ =", "пер Отклик =").replace("Ответ.УстановитьТело", "Отклик.УстановитьТело")
        for k, v in CASES["26"][1].items()}
    yield "27", "Настройки", "Виджет", example("27", """метод Вход(Ввод: Строка)
    возврат Настройки.Токен == Ввод
;
""", "Сервис")
    yield "28", "ЭтоАдминистратор", "Флаг", CASES["28"][1]


def measure(base, index, code, label, files):
    root = base / code / label
    root.mkdir(parents=True)
    for name, body in files.items():
        (root / name).write_text(body, encoding="utf-8")
    report = base / "out.json"
    report.unlink(missing_ok=True)
    with redirect_stdout(io.StringIO()):
        status = cli.main(["check", str(root), "--data-dir", str(index),
                           "--rules", "ПР-" + code, "--json", str(report)])
    if status not in (0, 1):
        raise RuntimeError((code, status))
    return sorted((Path(f["path"]).name, f["line"], f["message"])
                  for f in json.loads(report.read_text(encoding="utf-8"))["findings"])


def main():
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        index = data.build(Path(__file__).resolve().parent / "help", base / "index")
        cases = list(probes())
        assert [code for code, *_ in cases] == [f"{i:02}" for i in range(8, 29)]
        changes = 0
        for code, old, new, files in cases:
            renamed = {k: re.sub(rf"\b{old}\b", new, v) for k, v in files.items()}
            assert renamed != files, (code, old)
            before = measure(base, index, code, "before", files)
            after = measure(base, index, code, "after", renamed)
            expected = [(path, line, re.sub(rf"\b{old}\b", new, msg))
                        for path, line, msg in before]
            changed = sorted(expected) != after
            changes += changed
            print(f"ПР-{code}  {old} → {new}  {len(before)} → {len(after)}  "
                  f"{'изменение' if changed else 'совпадение'}", flush=True)
            if changed and len(before) == len(after):
                for _, _, message in before + after:
                    print("   ", message)
        print(f"Изменений в ответе анализатора — {changes} из {len(cases)}")


if __name__ == "__main__":
    main()
