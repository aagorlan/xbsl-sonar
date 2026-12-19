"""ПР-01: объект по ссылке с клиента под повышенными правами. Положительные и отрицательные примеры."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest

from xbsl_sonar import cli, data

HELP = Path(__file__).parent / "help"


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory) -> Path:
    return data.build(HELP, tmp_path_factory.mktemp("data"))


def check(tmp_path, monkeypatch, data_dir, code: str, other: str = "", *, layout: str = "modules") -> list[tuple[str, int]]:
    source = tmp_path / layout
    module = source / "Карточка.xbsl"
    module.parent.mkdir(parents=True, exist_ok=True)
    module.write_text(textwrap.dedent(code).lstrip(), encoding="utf-8")
    if other:
        (module.parent / "ОбщийМодуль.xbsl").write_text(textwrap.dedent(other).lstrip(), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    cli.main(["check", str(source), "--data-dir", str(data_dir), "--rules", "ПР-01", "--json", "находки.json"])
    found = json.loads((tmp_path / "находки.json").read_text(encoding="utf-8"))["findings"]
    return [(f["rule"], f["line"]) for f in found]


COMMON = """
    @ВПроекте
    @НаСервере @ДоступноСКлиента
    метод ПолучитьУчастника(): Участники.Ссылка?
        возврат Запрос{ВЫБРАТЬ ПЕРВЫЕ 1 Т.Владелец КАК Ссылка ИЗ Т КАК Т
            ГДЕ Т.Пользователь == %{Пользователи.ТекущийПользователь}}.Выполнить().ЕдинственныйИлиНеопределено()?.Ссылка
    ;

    @ВПроекте
    @НаСервере @ДоступноСКлиента
    метод ЭтоАдминистратор(): Булево
        возврат Пользователи.ТекущийПользователь?.Администратор ?? Ложь
    ;
"""


@pytest.mark.parametrize("layout", [".", "src", "компоненты/модули"])
def test_reference_from_client_under_privilege(tmp_path, monkeypatch, data_dir, layout):
    assert check(tmp_path, monkeypatch, data_dir, """
        @ВПроекте
        @НаСервере @ДоступноСКлиента
        статический метод ЗафиксироватьДоступ(Участник: Участники.Ссылка)
            знч НоваяЗапись = новый Журнал.Запись()
            НоваяЗапись.Пользователь = Пользователи.ТекущийПользователь
            НоваяЗапись.Участник = Участник
            исп КонтекстДоступа.Привилегированный()
            Журнал.Записать(НоваяЗапись)
        ;
    """, layout=layout) == [("ПР-01", 3)]


def test_nullable_reference_param(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Заявка(Участник: Участники.Ссылка?, Вид: Строка): Заявки.Запись?
            исп КонтекстДоступа.Привилегированный()
            возврат новый Заявки.КлючЗаписи(Участник = Участник).ЗагрузитьЗапись()
        ;
    """) == [("ПР-01", 2)]


def test_participant_taken_on_server_is_not_a_finding(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод ОтметитьОзнакомление(Подобласть: Области.Ссылка)
            знч ТекУчастник = ОбщийМодуль.ПолучитьУчастника()
            если ТекУчастник == Неопределено
                возврат
            ;
            исп КонтекстДоступа.Привилегированный()
            Подписки.Удалить(новый Подписки.КлючЗаписи(Участник = ТекУчастник, Область = Подобласть))
        ;
    """, COMMON) == []


def test_guard_method_is_a_check(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @Локально
        метод ПроверитьПрава()
            если не ОбщийМодуль.ЭтоАдминистратор()
                выбросить новый ИсключениеНедостаточноПрав("Только администратор")
            ;
        ;

        @НаСервере @ДоступноСКлиента
        метод Отключить(Обращение: Обращения.Ссылка)
            ПроверитьПрава()
            исп КонтекстДоступа.Привилегированный()
            Обращение.ЗагрузитьОбъект().Удалить()
        ;
    """, COMMON) == []


def test_same_name_in_other_module_is_not_a_check(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Снять(Участник: Участники.Ссылка)
            исп КонтекстДоступа.Привилегированный()
            Заявки.Удалить(новый Заявки.КлючЗаписи(Участник = Участник))
            Проверить()
        ;

        @Локально
        метод Проверить()
        ;
    """, COMMON + """
        метод Проверить()
            если Пользователи.ТекущийПользователь == Неопределено
                возврат
            ;
        ;
    """) == [("ПР-01", 2)]


def test_current_user_in_condition_is_a_check(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Профиль(Пользователь: Пользователи.Ссылка): Строка
            если Пользователь != Пользователи.ТекущийПользователь
                выбросить новый ИсключениеНедостаточноПрав("Чужой профиль")
            ;
            исп КонтекстДоступа.Привилегированный()
            возврат Пользователь.ЗагрузитьОбъект().Имя
        ;
    """) == []


def test_right_check_before_privilege_is_a_check(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        статический метод Удалить(Страница: Страницы.Ссылка)
            знч Объект = Страница.ЗагрузитьОбъект(Истина)
            КонтрольДоступа.ПроверитьПраво(Объект, Сущность.Право.Удаление)
            исп КонтекстДоступа.Привилегированный()
            Объект.Удалить()
        ;
    """) == []


def test_without_privilege_is_not_a_finding(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Скрыть(Опрос: Опросы.Ссылка, Участник: Участники.Ссылка)
            знч НоваяЗапись = новый СкрытыеОпросы.Запись()
            НоваяЗапись.Участник = Участник
            СкрытыеОпросы.Записать(НоваяЗапись)
        ;
    """) == []


def test_server_only_and_no_reference_params_are_not_findings(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере
        метод ЗаписатьПриглашение(Приглашенный: Участники.Ссылка, Код: Строка)
            исп КонтекстДоступа.Привилегированный()
            Приглашения.Записать(новый Приглашения.Запись(Приглашенный = Приглашенный))
        ;

        @НаСервере @ДоступноСКлиента
        метод Количество(Код: Строка, Пределы: Массив<Число>): Число
            исп КонтекстДоступа.Привилегированный()
            возврат 0
        ;
    """) == []


def test_reference_used_only_for_its_type_is_not_a_finding(tmp_path, monkeypatch, data_dir):
    # объект по ссылке не читается: нужен только её тип, данные общие для всего типа
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        статический метод ВидыДляТипа(Основание: Документы.Ссылка?): Массив<Виды.Ссылка>
            если Основание == Неопределено
                возврат []
            ;
            исп КонтекстДоступа.Привилегированный()
            знч ИмяТипа = Основание.ПолучитьТип().ВСтроку()
            возврат Запрос{ВЫБРАТЬ Ссылка ИЗ Виды ГДЕ ИмяТипа == %ИмяТипа}.Выполнить().Преобразовать(С -> С.Ссылка)
        ;
    """) == []


@pytest.mark.parametrize("использование", [
    "ГДЕ Основание == %Основание",                  # ссылка в отборе запроса
    "ГДЕ ИмяТипа == %{Основание.ПолучитьТип().ВСтроку()} И Основание == %{Основание}",
])
def test_reference_in_query_besides_type_is_a_finding(tmp_path, monkeypatch, data_dir, использование):
    assert check(tmp_path, monkeypatch, data_dir, f"""
        @НаСервере @ДоступноСКлиента
        статический метод ВидыДляТипа(Основание: Документы.Ссылка): Массив<Виды.Ссылка>
            исп КонтекстДоступа.Привилегированный()
            знч ИмяТипа = Основание.ПолучитьТип().ВСтроку()
            возврат Запрос{{ВЫБРАТЬ Ссылка ИЗ Виды {использование}}}.Выполнить().Преобразовать(С -> С.Ссылка)
        ;
    """) == [("ПР-01", 2)]


def test_reference_passed_to_call_or_read_is_a_finding(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        статический метод Вид(Основание: Документы.Ссылка): Строка
            исп КонтекстДоступа.Привилегированный()
            возврат Основание.ПолучитьТип().ВСтроку() + Описание(Основание)
        ;

        @НаСервере @ДоступноСКлиента
        статический метод Автор(Основание: Документы.Ссылка): Строка
            исп КонтекстДоступа.Привилегированный()
            возврат Основание.ЗагрузитьОбъект().Автор.Представление()
        ;
    """) == [("ПР-01", 2), ("ПР-01", 8)]

def test_late_identity_check_does_not_suppress_diagnostic(tmp_path, monkeypatch, data_dir):
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Описание(Элемент: Элементы.Ссылка): Строка
            исп КонтекстДоступа.Привилегированный()
            знч Текущий = ОбщийМодуль.ПолучитьУчастника()
            возврат Элемент.Представление()
        ;
    """, COMMON) == [("ПР-01", 2)]


def test_ambiguous_method_does_not_suppress_diagnostic(tmp_path, monkeypatch, data_dir):
    other = tmp_path / "modules" / "другая-библиотека"
    other.mkdir(parents=True)
    (other / "ОбщийМодуль.xbsl").write_text(textwrap.dedent(COMMON), encoding="utf-8")
    assert check(tmp_path, monkeypatch, data_dir, """
        @НаСервере @ДоступноСКлиента
        метод Описание(Элемент: Элементы.Ссылка): Строка
            ОбщийМодуль.ПолучитьУчастника()
            исп КонтекстДоступа.Привилегированный()
            возврат Элемент.Представление()
        ;
    """, """
        метод ПолучитьУчастника()
        ;
    """) == [("ПР-01", 2)]

@pytest.mark.parametrize(("package", "expected"), [
    ("DemoCRM", set()),
    ("Форум", set()),
    ("РассылкиИУведомления", {
        "ИзменитьОтказ", "Подписчики", "Подписан", "ПодписчикиПоОснованию",
    }),
    ("СборИдейИПожеланий", {"ПредставлениеПользователя"}),
])
def test_vendor_package_matches_manual_review(tmp_path, monkeypatch, data_dir, package, expected):
    vendor = os.environ.get("XBSL_VENDOR_DEMO")
    if not vendor:
        pytest.skip("Укажите XBSL_VENDOR_DEMO для сверки с исходниками вендора")
    source = Path(vendor).resolve() / package
    assert source.is_dir()
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "vendor.json"
    cli.main(["check", str(source), "--data-dir", str(data_dir), "--rules", "ПР-01", "--json", str(output)])
    findings = json.loads(output.read_text(encoding="utf-8"))["findings"]
    methods = [finding["message"].split("'")[1] for finding in findings]
    assert sorted(methods) == sorted(expected)


@pytest.mark.parametrize("statement", [
    "знч ЕстьПраво = Истина", "знч CheckRight = Истина",
    "Модель.ЕстьПраво()", "Model.CheckRight()", "Модель.КонтрольДоступа.ЕстьПраво()",
])
def test_unrelated_name_is_not_access_control(tmp_path, monkeypatch, data_dir, statement):
    assert check(tmp_path, monkeypatch, data_dir, f"""
        @НаСервере @ДоступноСКлиента
        статический метод Изменить(Вход: Счета.Ссылка)
            {statement}
            исп КонтекстДоступа.Привилегированный()
            Реестр.Записать(Вход)
        ;
    """) == [("ПР-01", 2)]
