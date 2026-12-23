"""漏洞五要素卡片：一次性抽取，供所有「是否同一漏洞」的判定复用。

五要素（对齐 Argo dedup 卡片）：
- 位置：漏洞点所在函数 + 文件:行；
- 入口：外部可触达入口（接口/端点/参数），未确认写「未确认」；
- 根因：可控输入 经 缺失校验 驱动 危险操作；
- 触发：触发前提条件；
- 后果：危害与影响半径。

卡片只从输入材料抽取，不做语义猜测。按「输入文本 + prompt 版本」的哈希
持久化到 ``vuln_element_card``，同一漏洞在 case 匹配、DTS 回归定位、
回归一致性判断之间共用，不重复调用 LLM。

失败策略：表缺失 / LLM 失败 / 字段不完整时返回 None，调用方回退到原有
标题+描述文本匹配，不阻断主流程。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict

from ..infra import llm as llm_mod
from ..infra.db_utils import db_query
from ..infra.log_util import log

_PROMPT_VERSION = "v3"
_FIELDS = ("location", "entry", "root_cause", "trigger", "impact")
_UNKNOWN = "未确认"

_PROMPT_SYSTEM = """你是漏洞结构化抽取器。只根据给定材料抽取漏洞五要素，不要猜测材料里没有的信息。

输出一个 JSON 对象，字段固定为：
{
  "location": "<函数名（相对路径:起-止 或 文件:行）>",
  "entry": "<外部可触达入口：接口/端点/参数；未确认则写“未确认”>",
  "root_cause": "<可控输入 经 缺失校验 驱动 危险操作>",
  "trigger": "<触发前提条件>",
  "impact": "<危害与影响半径>"
}

location / entry / root_cause 允许多值：材料中明确列出多个漏洞点、多个入口
或多条数据流时，必须全部列出，用分号「;」分隔，不得只选其一。

规则：
1. 同一个漏洞即使材料详略不同、来源不同，抽出的五要素语义必须一致；
   详略差异只应影响字段是否“未确认”，不应改变位置和根因的结论。
2. location 必须尽量包含 `文件.ext:行号`；材料给了源文件/行号时必须使用，
   不能用“登录接口”这类模糊位置替代真实文件行号。
3. 根因必须写成「可控输入 → 缺失/错误的校验 → 危险操作」的数据流，
   不要复述标题、现象或漏洞类型（如“存在 SQL 注入”不是根因）。
4. 入口/触发/后果只写材料能支撑的实际内容；缺失写“未确认”，不要猜测。
5. 不要添加材料里没有的攻击链、影响范围或触发条件；但材料中明确列出的
   多个入口、多个漏洞点或多条数据流必须全部保留，不得省略其中任何一项。
6. 只输出 JSON，不要 Markdown、解释或多余文字。"""


@dataclass
class VulnCard:
    location: str
    entry: str
    root_cause: str
    trigger: str
    impact: str

    def to_dict(self) -> dict:
        return asdict(self)

    def to_text(self) -> str:
        return (
            f"位置：{self.location}\n"
            f"入口：{self.entry}\n"
            f"根因：{self.root_cause}\n"
            f"触发：{self.trigger}\n"
            f"后果：{self.impact}"
        )


def _norm_case(case: dict) -> dict:
    """统一不同来源 case 的字段名。"""
    return {
        "title": str(case.get("title") or case.get("vuln_title") or "").strip(),
        "description": str(case.get("description") or "").strip(),
        "vuln_type": str(
            case.get("vuln_type") or case.get("category") or "").strip(),
        "source_file": str(case.get("source_file") or "").strip(),
        "source_function": str(case.get("source_function") or "").strip(),
        "source_line": str(case.get("source_line") or "").strip(),
        "locator": str(case.get("locator") or "").strip(),
    }


def _case_key(case: dict) -> str:
    n = _norm_case(case)
    raw = json.dumps(
        [_PROMPT_VERSION, n["title"], n["description"], n["vuln_type"],
         n["source_file"], n["source_function"], n["source_line"],
         n["locator"]],
        ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _case_prompt(case: dict) -> str:
    n = _norm_case(case)
    parts = [f"标题: {n['title'] or '（空）'}"]
    if n["vuln_type"]:
        parts.append(f"类型: {n['vuln_type']}")
    if n["source_file"]:
        loc = n["source_file"]
        if n["source_line"]:
            loc += f":{n['source_line']}"
        parts.append(f"源文件: {loc}")
    if n["source_function"]:
        parts.append(f"源函数: {n['source_function']}")
    if n["locator"]:
        parts.append(f"定位: {n['locator']}")
    parts.append(f"描述: {n['description'] or '（空）'}")
    return "\n".join(parts)


def _fallback_location(case: dict) -> str:
    n = _norm_case(case)
    if not n["source_file"]:
        return ""
    loc = n["source_file"]
    if n["source_line"]:
        loc += f":{n['source_line']}"
    return f"{n['source_function']}（{loc}）" if n["source_function"] else loc


def _build_card(case: dict) -> VulnCard | None:
    try:
        data = llm_mod.chat_json(
            [
                {"role": "system", "content": _PROMPT_SYSTEM},
                {"role": "user", "content": _case_prompt(case)},
            ],
            required_keys=list(_FIELDS),
            temperature=0,
            reasoning_effort="none",
        )
    except Exception as e:
        log("VULN_CARD", f"五要素抽取失败: {e}")
        return None

    vals = {}
    for k in _FIELDS:
        v = str(data.get(k) or "").strip()
        vals[k] = v or _UNKNOWN
    if vals["location"] == _UNKNOWN:
        vals["location"] = _fallback_location(case) or _UNKNOWN
    # 根因是同一漏洞判定的核心锚点；缺失时回退原文本匹配。
    if vals["root_cause"] == _UNKNOWN:
        return None
    return VulnCard(**vals)


def _load_cached(keys: list[str]) -> dict[str, VulnCard]:
    out: dict[str, VulnCard] = {}
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        ph = ",".join(["%s"] * len(chunk))

        def _do(cur, _chunk=chunk, _ph=ph):
            cur.execute(
                "SELECT cache_key, location, entry, root_cause, `trigger`, impact "
                f"FROM vuln_element_card WHERE cache_key IN ({_ph})",
                tuple(_chunk))
            return cur.fetchall()

        try:
            for row in db_query(_do):
                out[str(row[0])] = VulnCard(
                    location=str(row[1] or _UNKNOWN),
                    entry=str(row[2] or _UNKNOWN),
                    root_cause=str(row[3] or _UNKNOWN),
                    trigger=str(row[4] or _UNKNOWN),
                    impact=str(row[5] or _UNKNOWN))
        except Exception as e:
            log("VULN_CARD", f"读取五要素缓存失败(按未命中处理): {e}")
            return {}
    return out


def _save_cards(items: list[tuple[str, dict, VulnCard]]) -> None:
    if not items:
        return

    def _do(cur):
        for key, case, card in items:
            n = _norm_case(case)
            cur.execute(
                "INSERT IGNORE INTO vuln_element_card "
                "(cache_key, title, location, entry, root_cause, `trigger`, "
                " impact, prompt_version, model) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (key, n["title"][:500], card.location, card.entry,
                 card.root_cause, card.trigger, card.impact,
                 _PROMPT_VERSION, ""))

    try:
        db_query(_do)
    except Exception as e:
        log("VULN_CARD", f"写入五要素缓存失败(忽略): {e}")


def cards_for_cases(cases: list[dict], evaluation_id: str = "",
                    cancel_cb=None) -> list[VulnCard | None]:
    """按输入顺序返回五要素卡片；生成/缓存失败的位置为 None。

    同一批内相同文本只生成一次；跨批次/跨评测走 DB 缓存。
    """
    if not cases:
        return []
    if not llm_mod.is_enabled():
        return [None] * len(cases)
    keys = [_case_key(c) for c in cases]
    unique: dict[str, dict] = {}
    for key, case in zip(keys, cases):
        unique.setdefault(key, case)

    cached = _load_cached(list(unique))
    missing = [(k, c) for k, c in unique.items() if k not in cached]
    if missing:
        log("VULN_CARD",
            f"五要素生成: {len(cached)} 命中缓存, {len(missing)} 待抽取",
            eval_id=evaluation_id or None)

        def _one(item):
            key, case = item
            return key, case, _build_card(case)

        futures = llm_mod.submit_llm_batch(
            _one, missing, cancel_cb=cancel_cb)
        built = []
        for fut in futures:
            try:
                key, case, card = fut.result()
            except Exception as e:
                log("VULN_CARD", f"五要素批量抽取失败: {e}",
                    eval_id=evaluation_id or None)
                continue
            if card is not None:
                cached[key] = card
                built.append((key, case, card))
        _save_cards(built)

    return [cached.get(k) for k in keys]


def _entity_id(case: dict) -> str:
    return str(case.get("case_id") or case.get("dts_id")
               or case.get("id") or "").strip()


def _get_binding(entity_kind: str,
                 entity_id: str) -> tuple[str, str, str] | None:
    """返回 (source_hash, card_key, prompt_version)。"""
    if not entity_kind or not entity_id:
        return None

    def _do(cur):
        cur.execute(
            "SELECT source_hash, card_key, prompt_version "
            "FROM vuln_card_binding "
            "WHERE entity_kind=%s AND entity_id=%s",
            (entity_kind, entity_id))
        return cur.fetchone()

    try:
        row = db_query(_do)
    except Exception as e:
        log("VULN_CARD", f"读取卡片实体映射失败(按未命中处理): {e}")
        return None
    return (str(row[0] or ""), str(row[1] or ""),
            str(row[2] or "")) if row else None


def _binding_is_current(binding: tuple[str, str, str]) -> bool:
    return binding[2] == _PROMPT_VERSION


def _load_card_by_key(card_key: str) -> VulnCard | None:
    if not card_key:
        return None

    def _do(cur):
        cur.execute(
            "SELECT location, entry, root_cause, `trigger`, impact "
            "FROM vuln_element_card WHERE cache_key=%s",
            (card_key,))
        return cur.fetchone()

    try:
        row = db_query(_do)
    except Exception as e:
        log("VULN_CARD", f"读取卡片失败: {e}")
        return None
    if not row:
        return None
    return VulnCard(
        location=str(row[0] or _UNKNOWN),
        entry=str(row[1] or _UNKNOWN),
        root_cause=str(row[2] or _UNKNOWN),
        trigger=str(row[3] or _UNKNOWN),
        impact=str(row[4] or _UNKNOWN))


def bind_card(entity_kind: str, entity_id: str, source_hash: str,
              card_key: str) -> None:
    if not entity_kind or not entity_id or not card_key:
        return

    def _do(cur):
        cur.execute(
            "INSERT INTO vuln_card_binding "
            "(entity_kind, entity_id, source_hash, card_key, prompt_version) "
            "VALUES (%s,%s,%s,%s,%s) "
            "ON DUPLICATE KEY UPDATE source_hash=VALUES(source_hash), "
            "card_key=VALUES(card_key), prompt_version=VALUES(prompt_version)",
            (entity_kind, entity_id, source_hash, card_key,
             _PROMPT_VERSION))

    try:
        db_query(_do)
    except Exception as e:
        log("VULN_CARD", f"写入卡片实体映射失败(忽略): {e}")


def get_entity_card(entity_kind: str, entity_id: str) -> VulnCard | None:
    """按实体取当前 prompt 版本的卡片；旧版本绑定视为未命中。"""
    binding = _get_binding(entity_kind, entity_id)
    if not binding or not _binding_is_current(binding):
        return None
    return _load_card_by_key(binding[1])


def get_entity_card_info(entity_kind: str, entity_id: str) -> dict | None:
    """返回实体卡片及绑定元数据，供只读审计接口使用。"""
    binding = _get_binding(entity_kind, entity_id)
    if not binding:
        return None
    card = _load_card_by_key(binding[1])
    if card is None:
        return None
    return {
        "entity_kind": entity_kind,
        "entity_id": entity_id,
        "source_hash": binding[0],
        "card_key": binding[1],
        "prompt_version": binding[2],
        "is_current": _binding_is_current(binding),
        "current_prompt_version": _PROMPT_VERSION,
        "card": card.to_dict(),
    }


def attach_entity_cards(cases: list[dict], entity_kind: str,
                        evaluation_id: str = "", cancel_cb=None) -> int:
    """优先复用实体已绑定的卡片；缺失或源文本变化时才生成。

    返回附加 ``vuln_card`` 的条数。
    """
    if not cases:
        return 0
    attached = 0
    missing: list[dict] = []
    for case in cases:
        eid = _entity_id(case)
        key = _case_key(case)
        binding = _get_binding(entity_kind, eid) if eid else None
        if (binding and _binding_is_current(binding)
                and binding[0] == key):
            card = _load_card_by_key(binding[1])
            if card is not None:
                case["vuln_card"] = card.to_dict()
                attached += 1
                continue
        missing.append(case)

    if missing:
        attached += attach_cards(
            missing, evaluation_id=evaluation_id,
            cancel_cb=cancel_cb, entity_kind=entity_kind)
    return attached


def ensure_entity_card(entity_kind: str, entity_id: str, case: dict,
                       evaluation_id: str = "",
                       cancel_cb=None) -> VulnCard | None:
    """取实体卡片；没有则用 ``case`` 生成并绑定，失败返回 None。"""
    if not entity_kind or not entity_id:
        return None
    card = get_entity_card(entity_kind, entity_id)
    if card is not None:
        return card
    cards = cards_for_cases([case], evaluation_id=evaluation_id,
                            cancel_cb=cancel_cb)
    card = cards[0] if cards else None
    if card is not None:
        key = _case_key(case)
        bind_card(entity_kind, entity_id, key, key)
    return card


def attach_bound_cards(cases: list[dict], entity_kind: str,
                       evaluation_id: str = "", cancel_cb=None) -> int:
    """优先直接复用实体绑定卡（不比较源文本），缺失才生成。

    用于「实体卡已在上游用更完整材料生成」的场景，避免匹配阶段用
    归一化文本重新生成并覆盖同一实体的卡片。
    """
    if not cases:
        return 0
    attached = 0
    missing: list[dict] = []
    for case in cases:
        eid = _entity_id(case)
        card = get_entity_card(entity_kind, eid) if eid else None
        if card is not None:
            case["vuln_card"] = card.to_dict()
            attached += 1
        else:
            missing.append(case)
    if missing:
        attached += attach_cards(
            missing, evaluation_id=evaluation_id,
            cancel_cb=cancel_cb, entity_kind=entity_kind)
    return attached


def attach_cards(cases: list[dict], evaluation_id: str = "",
                 cancel_cb=None, entity_kind: str = "") -> int:
    """为 case 列表附加 ``vuln_card`` 字段，返回成功附加的条数。

    指定 ``entity_kind`` 时，同时写入实体→卡片映射，供后续阶段复用。
    """
    cards = cards_for_cases(cases, evaluation_id=evaluation_id,
                            cancel_cb=cancel_cb)
    attached = 0
    for case, card in zip(cases, cards):
        if card is None:
            continue
        case["vuln_card"] = card.to_dict()
        attached += 1
        if entity_kind:
            eid = _entity_id(case)
            if eid:
                bind_card(entity_kind, eid, _case_key(case), _case_key(case))
    return attached
