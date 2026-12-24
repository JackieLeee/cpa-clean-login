"""Built-in intelligence-test question bank (self-authored prompts, not from cockpit-tools)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .native_eval import CANDY_EXPECTED_ANSWER, CANDY_PROMPT

BankKind = Literal["candy", "pelican", "audio"]


@dataclass(frozen=True)
class BankQuestion:
    id: str
    title: str
    kind: BankKind
    prompt: str
    expected: int | str | None = None
    variant: str | None = None


_QUESTIONS: list[BankQuestion] = [
    BankQuestion(
        id="candy_classic",
        title="糖果组合最坏情况（标准题）",
        kind="candy",
        prompt=CANDY_PROMPT,
        expected=CANDY_EXPECTED_ANSWER,
    ),
    BankQuestion(
        id="candy_simple_sum",
        title="简单算术：1+2+3+4+5",
        kind="candy",
        prompt=(
            "不使用任何工具，也不要创建或修改文件，直接推理并在最后一行只给出最终整数结果。\n\n"
            "计算 1+2+3+4+5 的和。"
        ),
        expected=15,
    ),
    BankQuestion(
        id="pelican_bike",
        title="鹈鹕骑自行车（SVG）",
        kind="pelican",
        prompt="",
        variant="original",
    ),
]


def list_bank_questions() -> list[dict[str, object]]:
    return [
        {
            "id": q.id,
            "title": q.title,
            "kind": q.kind,
            "expected": q.expected,
            "variant": q.variant,
        }
        for q in _QUESTIONS
    ]


def get_bank_question(question_id: str) -> BankQuestion:
    key = (question_id or "").strip()
    for q in _QUESTIONS:
        if q.id == key:
            return q
    raise ValueError(f"Unknown bank question: {question_id!r}")