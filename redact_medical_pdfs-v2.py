#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для автоматического обезличивания (маскирования и удаления) персональных данных
и врачебной тайны в медицинских PDF-документах (152-ФЗ, 323-ФЗ).

Поддерживает:
- обработку одиночного PDF-файла;
- пакетную обработку всех PDF-файлов в указанной папке (включая подпапки);
- реальное удаление текста из слоя PDF (redaction) через PyMuPDF (fitz);
- два режима: `mask` (маскировка с заменой на метки/частичное скрытие) и `remove` (полное удаление);
- генерацию отчёта об обезличивании (JSON и Markdown).

Установка зависимостей:
    pip install pymupdf

Примеры запуска:
    # Одиночный файл
    python redact_medical_pdfs.py -i "Пациент04_АК.pdf" -o "./output" --mode mask

    # Папка с файлами (рекурсивно)
    python redact_medical_pdfs.py -i "./docs" -o "./output" --mode mask --recursive

    # С дополнительным словарём точных замен (ФИО, клиники, врачи, адреса)
    python redact_medical_pdfs.py -i "./docs" -o "./output" --config custom_rules.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    import fitz  # PyMuPDF
except ImportError:
    print(
        "Ошибка: не установлена библиотека PyMuPDF.\n"
        "Установите её командой: pip install pymupdf",
        file=sys.stderr,
    )
    sys.exit(1)


# -----------------------------
# Правила поиска сущностей
# -----------------------------

@dataclass
class RedactionRule:
    category: str
    pattern: re.Pattern
    mask_label: str
    keep_year: bool = False


def build_default_rules() -> List[RedactionRule]:
    """Базовый набор регулярных выражений для медицинских документов РФ."""
    return [
        # СНИЛС: 123-456-789 01 или 123-456-789-01
        RedactionRule(
            category="SNILS",
            pattern=re.compile(r"\b\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2}\b"),
            mask_label="[СНИЛС МАСК.]",
        ),
        # Полис ОМС / ЕНП (16 цифр)
        RedactionRule(
            category="OMS_POLICY",
            pattern=re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"),
            mask_label="[ПОЛИС ОМС]",
        ),
        # ИНН (10 или 12 цифр с явным префиксом)
        RedactionRule(
            category="INN",
            pattern=re.compile(r"(?i)\bИНН\s*[:№]?\s*\d{10,12}\b"),
            mask_label="ИНН [МАСК.]",
        ),
        # Паспорт РФ (серия и номер с явным контекстом)
        RedactionRule(
            category="PASSPORT",
            pattern=re.compile(
                r"(?i)(?:паспорт\s*(?:РФ)?|серия\s*и\s*номер)\s*[:№]?\s*\d{2}\s?\d{2}\s*(?:№\s*)?\d{6}"
            ),
            mask_label="[ПАСПОРТ]",
        ),
        # Телефоны РФ
        RedactionRule(
            category="PHONE",
            pattern=re.compile(
                r"(?:\+7|8)[\s\-\(\)]*\d{3}[\s\-\(\)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}\b"
            ),
            mask_label="[ТЕЛЕФОН]",
        ),
        # Email
        RedactionRule(
            category="EMAIL",
            pattern=re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
            mask_label="[EMAIL]",
        ),
        # Номера воинских частей (например, в/ч 12345)
        RedactionRule(
            category="MILITARY_UNIT",
            pattern=re.compile(r"(?i)\bв/ч\s*№?\s*\d{4,6}(?:-[А-ЯA-Z])?\b"),
            mask_label="[В/Ч МАСК.]",
        ),
        # Даты рождения и полные даты формата ДД.ММ.ГГГГ
        RedactionRule(
            category="DATE",
            pattern=re.compile(r"\b(0?[1-9]|[12]\d|3[01])\.(0?[1-9]|1[0-2])\.(19\d{2}|20\d{2})\b"),
            mask_label="[ДАТА]",
            keep_year=True,
        ),
        # ФИО (3 слова с заглавной буквы подряд, кириллица) — эвристика
        RedactionRule(
            category="FIO_HEURISTIC",
            pattern=re.compile(
                r"\b[А-ЯЁ][а-яё]{1,25}\s+[А-ЯЁ][а-яё]{1,25}\s+[А-ЯЁ][а-яё]{2,25}(?:вич|вна|ич|на|оглы|кызы)\b"
            ),
            mask_label="[ФИО]",
        ),
        # Фамилия И.О.
        RedactionRule(
            category="FIO_INITIALS",
            pattern=re.compile(r"\b[А-ЯЁ][а-яё]{2,25}\s+[А-ЯЁ]\.\s?[А-ЯЁ]\.?(?!\w)"),
            mask_label="[ФИО]",
        ),
        # Медицинские организации (базовые шаблоны)
        RedactionRule(
            category="MEDICAL_ORG",
            pattern=re.compile(
                r"(?i)\b(?:ГУЗ|ГБУЗ|ФГБУ|ОГБУЗ|МУЗ|ЧУЗ|ООО|ФКУЗ)\s*[«\"][^»\"]{3,80}[»\"]"
            ),
            mask_label="[МЕД. ОРГАНИЗАЦИЯ]",
        ),
    ]


@dataclass
class FileReport:
    source_file: str
    output_file: str
    pages_processed: int = 0
    total_redactions: int = 0
    by_category: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


def load_custom_terms(config_path: Optional[Path]) -> Dict[str, List[str]]:
    """
    Загружает пользовательский JSON-файл с точными строками для обезличивания.
    Пример структуры custom_rules.json:
    {
      "PATIENT_NAME": ["Иванов Иван Иванович", "Иванова И.И."],
      "DOCTOR_NAME": ["Петров П.П."],
      "CLINIC": ["Суворовская ЦРБ", "ТОКБ"],
      "INSURER": ["СОГАЗ-Мед", "Капитал МС"],
      "ADDRESS": ["г. Тула, ул. Примерная, д. 1"]
    }
    """
    if not config_path:
        return {}
    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Файл конфигурации должен содержать JSON-объект {категория: [строки]}.")
    return {str(k): [str(v) for v in vals if str(v).strip()] for k, vals in data.items()}


def format_replacement(match_text: str, rule: RedactionRule, mode: str) -> str:
    """Формирует текст замены в зависимости от режима (`mask` или `remove`)."""
    if mode == "remove":
        return ""
    if rule.keep_year and rule.category == "DATE":
        m = re.search(r"(19\d{2}|20\d{2})", match_text)
        if m:
            return f"**.**.{m.group(1)}"
    return rule.mask_label


def redact_pdf(
    input_path: Path,
    output_path: Path,
    rules: List[RedactionRule],
    custom_terms: Dict[str, List[str]],
    mode: str = "mask",
) -> FileReport:
    """Выполняет обезличивание одного PDF-файла с реальным удалением текста."""
    report = FileReport(source_file=str(input_path), output_file=str(output_path))
    counter: Counter = Counter()

    doc = fitz.open(str(input_path))
    report.pages_processed = len(doc)

    # Очистка метаданных PDF
    try:
        doc.set_metadata({})
    except Exception as exc:
        report.warnings.append(f"Не удалось очистить метаданные PDF: {exc}")

    for page_index, page in enumerate(doc):
        page_text = page.get_text("text")
        if not page_text.strip():
            report.warnings.append(
                f"Стр. {page_index + 1}: текстовый слой пуст (возможен скан — требуется OCR перед обезличиванием)."
            )
            continue

        # 1. Пользовательские точные фразы
        for category, terms in custom_terms.items():
            for term in terms:
                rects = page.search_for(term)
                if rects:
                    replacement = "" if mode == "remove" else f"[{category}]"
                    for rect in rects:
                        page.add_redact_annot(
                            rect,
                            text=replacement,
                            fill=(0, 0, 0) if mode == "remove" else (1, 1, 1),
                            text_color=(0, 0, 0),
                            fontsize=8,
                        )
                        counter[category] += 1

        # 2. Регулярные выражения
        found_spans: set[Tuple[str, str]] = set()
        for rule in rules:
            for match in rule.pattern.finditer(page_text):
                matched_text = match.group(0).strip()
                if not matched_text:
                    continue
                key = (rule.category, matched_text)
                if key in found_spans:
                    continue
                found_spans.add(key)

                rects = page.search_for(matched_text)
                if rects:
                    replacement = format_replacement(matched_text, rule, mode)
                    for rect in rects:
                        page.add_redact_annot(
                            rect,
                            text=replacement,
                            fill=(0, 0, 0) if mode == "remove" else (1, 1, 1),
                            text_color=(0, 0, 0),
                            fontsize=7,
                        )
                        counter[rule.category] += 1

        # Применяем все пометки на странице — текст удаляется из слоя PDF
        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(output_path), garbage=4, deflate=True, clean=True)
    doc.close()

    report.by_category = dict(counter)
    report.total_redactions = sum(counter.values())
    return report


def collect_pdf_files(input_path: Path, recursive: bool = False) -> List[Path]:
    """Собирает список PDF-файлов из одиночного пути или папки."""
    if input_path.is_file():
        if input_path.suffix.lower() != ".pdf":
            raise ValueError(f"Указанный файл не является PDF: {input_path}")
        return [input_path]
    if input_path.is_dir():
        pattern = "**/*.pdf" if recursive else "*.pdf"
        return sorted(p for p in input_path.glob(pattern) if p.is_file())
    raise FileNotFoundError(f"Путь не найден: {input_path}")


def save_reports(reports: List[FileReport], output_dir: Path, mode: str) -> None:
    """Сохраняет сводный отчёт об обезличивании в JSON и Markdown."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    json_path = output_dir / "deidentification_report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "generated_at": timestamp,
                "mode": mode,
                "files": [r.__dict__ for r in reports],
            },
            f,
            ensure_ascii=False,
            indent=2,
        )

    md_path = output_dir / "deidentification_report.md"
    lines = [
        "# Отчёт об обезличивании медицинских документов",
        "",
        f"- **Дата обработки:** {timestamp}",
        f"- **Режим:** `{mode}`",
        f"- **Обработано файлов:** {len(reports)}",
        "",
        "## Сводка по файлам",
        "",
    ]
    for r in reports:
        lines.append(f"### `{Path(r.source_file).name}`")
        lines.append(f"- **Страниц:** {r.pages_processed}")
        lines.append(f"- **Всего замен:** {r.total_redactions}")
        if r.by_category:
            lines.append("- **Категории:**")
            for cat, count in sorted(r.by_category.items()):
                lines.append(f"  - `{cat}`: {count}")
        if r.warnings:
            lines.append("- **Предупреждения (проверить вручную):**")
            for w in r.warnings[:20]:
                lines.append(f"  - {w}")
            if len(r.warnings) > 20:
                lines.append(f"  - ... и ещё {len(r.warnings) - 20} предупреждений (см. JSON)")
        lines.append("")

    lines.extend([
        "## Остаточные риски и рекомендации",
        "- Автоматические регулярные выражения могут не распознать редкие формы склонения ФИО, нестандартные адреса или рукописный текст.",
        "- Страницы без текстового слоя (сканы) требуют предварительного OCR (например, Tesseract) либо визуального закрашивания.",
        "- Перед передачей документов третьим лицам рекомендуется выборочная ручная проверка итоговых PDF.",
        "",
    ])
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"Отчёты сохранены:\n  - {json_path}\n  - {md_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Обезличивание (маскировка/удаление) персональных данных в PDF-файлах и папках."
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        type=Path,
        help="Путь к одиночному PDF-файлу или папке с PDF-файлами.",
    )
    parser.add_argument(
        "-o", "--output",
        required=True,
        type=Path,
        help="Папка для сохранения обезличенных PDF и отчёта.",
    )
    parser.add_argument(
        "--mode",
        choices=["mask", "remove"],
        default="mask",
        help="Режим: mask (маскировка с метками, сохранение года у дат) или remove (полное удаление).",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Искать PDF-файлы рекурсивно во всех подпапках.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Путь к JSON-файлу с дополнительными точными фразами для обезличивания.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    rules = build_default_rules()
    custom_terms = load_custom_terms(args.config)
    pdf_files = collect_pdf_files(args.input, recursive=args.recursive)

    if not pdf_files:
        print("PDF-файлы не найдены.", file=sys.stderr)
        sys.exit(0)

    print(f"Найдено PDF-файлов: {len(pdf_files)}. Режим: {args.mode}")
    reports: List[FileReport] = []

    for pdf_file in pdf_files:
        if args.input.is_dir():
            rel_path = pdf_file.relative_to(args.input)
            out_file = args.output / rel_path.with_name(f"{rel_path.stem}_masked.pdf")
        else:
            out_file = args.output / f"{pdf_file.stem}_masked.pdf"

        print(f"Обработка: {pdf_file} -> {out_file}")
        rep = redact_pdf(
            input_path=pdf_file,
            output_path=out_file,
            rules=rules,
            custom_terms=custom_terms,
            mode=args.mode,
        )
        reports.append(rep)
        print(f"  Готово: {rep.pages_processed} стр., замен: {rep.total_redactions}")

    save_reports(reports, args.output, args.mode)


if __name__ == "__main__":
    main()
