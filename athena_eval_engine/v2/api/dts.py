"""问题单 API 端点。

端点：
- GET    /api/v2/dts                        — 列出问题单（支持过滤）
- GET    /api/v2/dts/{dts_id}               — 获取单个问题单详情
- PUT    /api/v2/dts/{dts_id}               — 更新问题单（root_cause/solution/status）
- GET    /api/v2/dts/stats                   — 获取统计
- GET    /api/v2/dts/post-regression-fpr/{evaluation_id} — 获取回归后误报率
- GET    /api/v2/dts/by-case/{case_id}       — 按 case 列出问题单
- GET    /api/v2/dts/by-task/{task_id}       — 按原始数据任务 ID 列出问题单
- POST   /api/v2/dts/regression-verify      — 回归验证：判断误报是否消除
"""
from __future__ import annotations

import json
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ...infrastructure.concurrency import get as _conc_get
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log
from ..persistence.dts_repo import (
    attach_list_confirmation,
    get_dts_issue,
    list_dts_issues,
    update_dts_issue,
    update_dts_issues_by_case_id,
    insert_regression_result,
    update_regression_result,
    get_dts_stats,
    list_dts_by_case,
    list_dts_by_task,
    get_post_regression_fpr,
    get_effective_regression,
)

router = APIRouter(prefix="/api/v2/dts", tags=["dts"])


def _attach_sources(issues: list[dict]) -> None:
    """给问题单补 source（platform/his），供列表页区分来源。"""
    eids = sorted({str(i.get("evaluation_id") or "") for i in issues
                   if i.get("evaluation_id")})
    mapping: dict[str, str] = {}
    if eids:
        ph = ",".join(["%s"] * len(eids))

        def _do(cur):
            cur.execute(
                "SELECT evaluation_id, "
                "JSON_UNQUOTE(JSON_EXTRACT(config_json,'$.manifest.source')) "
                f"FROM evaluation_snapshot WHERE evaluation_id IN ({ph})",
                tuple(eids))
            return {str(r[0]): (str(r[1]) if r[1] else "platform")
                    for r in cur.fetchall()}
        try:
            mapping = _db_query(_do) or {}
        except Exception:
            mapping = {}
    for i in issues:
        i["source"] = mapping.get(str(i.get("evaluation_id") or ""), "platform")


# ---------------------------------------------------------------------------
# Pydantic 模型
# ---------------------------------------------------------------------------

class DTSUpdate(BaseModel):
    """问题单更新模型。"""
    root_cause: str | None = None
    solution: str | None = None
    status: str | None = None
    close_reason: str | None = None
    replay_eval_id: str | None = None
    replay_result: str | None = None
    # 冲突裁决单（知识证据与人工标注矛盾）关闭时必填——四选一：
    # agent_should_have_queried（该查没查）/ knowledge_wrong（知识有误）/
    # knowledge_missing（知识缺失）/ vuln_stands（漏洞成立——无佐证默认方向）
    adjudication: str | None = None


class RegressionVerifyRequest(BaseModel):
    """回归验证请求体。

    输入原始数据的任务 ID，以及问题单 ID（dts_id）或 case_id 之一定位问题单，
    以及对应漏洞的描述、标题和是否漏洞判定，判断该问题单对应的误报是否已消除。
    dts_id 与 case_id 二选一即可，同时填写时优先 dts_id。

    is_vulnerable 三态：true=漏洞、false=非漏洞、null=人工审核
    （回归方 verdict 为 MANUAL_REVIEW，未出漏洞/非漏洞结论，不参与
    回归通过/不通过判定，等人工审视后再定）。
    verdict：可选，回归方原始 verdict（如 CONFIRMED / FALSE_POSITIVE /
    MANUAL_REVIEW）。仅用于"上报原始结论"展示——MANUAL_REVIEW 时
    is_vulnerable=false 走非漏洞流程，但界面显示"人工审视"。
    """
    task_id: str
    dts_id: str = ""
    case_id: str = ""
    vuln_title: str = ""
    vuln_description: str = ""
    is_vulnerable: bool | None
    verdict: str = ""


# k8s 内网域名后缀：.<namespace>.svc.<cluster-domain>
_SVC_SUFFIX = re.compile(r"\.([^.]+)\.svc(\.[^.]+)*$")


def _caller_service(request: Request | None) -> str:
    """把请求来源 IP 反查成 k8s service 名，作为回归方标识。

    必须在请求发生时同步解析：Pod 删除后 PTR 记录随之消失，IP 也会
    被复用；事后反查会张冠李戴。解析失败或不在集群内时返回 unknown，
    不返回 IP——IP 复用会让归因看起来精确、实际上是错的。

    反查结果形如 ``10-42-0-62.eval-engine.secflow-ns.svc.cluster.local``，
    去掉公共后缀后取最后一段，同一 service 的多个副本归并为一个名字。
    """
    ip = ""
    try:
        if request is not None and request.client is not None:
            ip = request.client.host or ""
    except Exception:
        ip = ""
    if not ip:
        return "unknown"
    try:
        host, _, _ = socket.gethostbyaddr(ip)
    except Exception:
        return "unknown"
    m = _SVC_SUFFIX.search(host)
    if not m:
        return "unknown"
    service = host[:m.start()].rsplit(".", 1)[-1]
    return service or "unknown"


# ---------------------------------------------------------------------------
# 端点
# ---------------------------------------------------------------------------

@router.get("")
def list_issues(
    evaluation_id: str | None = None,
    agent_type: str | None = None,
    status: str | None = None,
    cause_code: str | None = None,
    case_type: str | None = None,
    responsibility: str | None = None,
    label_quality: str | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
):
    """列出问题单（支持过滤、搜索、分页）。

    q：搜索关键词，模糊匹配 dts_id / vuln_title / case_id /
    evaluation_name / evaluation_id / task_id（后端查询，非前端过滤）。
    label_quality：标注质量（precise=精确 / imprecise=不精确，SQL 层过滤）。
    stats 与 issues 使用同一套过滤条件。
    """
    try:
        issues, total = list_dts_issues(
            evaluation_id=evaluation_id,
            agent_type=agent_type,
            status=status,
            cause_code=cause_code,
            case_type=case_type,
            responsibility=responsibility,
            label_quality=label_quality,
            q=q,
            limit=limit,
            offset=offset,
        )
        # 人工确认信息（标注理由/终审者）：只读当前页的分析文件补齐，
        # 失败/缺失静默降级（详情页有实时回填与完整展示）
        attach_list_confirmation(issues)
        _attach_sources(issues)
        stats = get_dts_stats(
            evaluation_id=evaluation_id,
            agent_type=agent_type,
            status=status,
            cause_code=cause_code,
            case_type=case_type,
            responsibility=responsibility,
            label_quality=label_quality,
            q=q,
        )
    except Exception as e:

        log("DTS_API", f"list_issues 查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"查询问题单失败: {e}")
    return {"issues": issues, "count": len(issues), "total": total, "stats": stats}


@router.get("/stats")
def get_stats(
    evaluation_id: str | None = None,
    agent_type: str | None = None,
    status: str | None = None,
    cause_code: str | None = None,
    case_type: str | None = None,
    responsibility: str | None = None,
    label_quality: str | None = None,
    q: str | None = None,
):
    """获取问题单统计（过滤口径与列表一致）。"""
    try:
        stats = get_dts_stats(
            evaluation_id=evaluation_id,
            agent_type=agent_type,
            status=status,
            cause_code=cause_code,
            case_type=case_type,
            responsibility=responsibility,
            label_quality=label_quality,
            q=q,
        )
    except Exception as e:

        log("DTS_API", f"get_stats 查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"查询统计失败: {e}")
    return stats


@router.get("/post-regression-fpr/{evaluation_id}")
def get_post_fpr(evaluation_id: str):
    """获取回归后误报率/漏报率。

    根据问题单的回归验证状态计算，按 case_type 拆分：
    - passed：问题已消除（回归验证后漏洞不存在）
    - failed：问题未消除（回归验证后漏洞仍存在）
    - open：未参与回归验证

    回归后误报率（FP 单）= failed / (passed + failed)。
    回归后漏报率（FN 单）= failed / (passed + failed)。
    无对应回归数据时返回 None。
    """
    try:
        return get_post_regression_fpr(evaluation_id)
    except Exception as e:

        log("DTS_API", f"get_post_fpr 查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"查询回归误报率失败: {e}")


@router.get("/by-case/{case_id}")
def list_by_case(case_id: str):
    """按 case 列出问题单。"""
    try:
        issues = list_dts_by_case(case_id)
        _attach_sources(issues)
    except Exception as e:

        log("DTS_API", f"list_by_case 查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"按 case 查询问题单失败: {e}")
    return {"issues": issues, "count": len(issues)}


@router.get("/by-task/{task_id}")
def list_by_task(task_id: str):
    """按原始数据任务 ID 列出问题单（精简版）。

    用于回归验证流程的第一步：查询某个挖掘任务下产生了哪些问题单，
    获取问题单 ID 后提交回归验证。

    返回 dts_id、vuln_title（漏洞标题）、case_type（FP=误报单 / FN=漏报单）、
    raw_report（基线对应原始漏洞报告，Markdown 格式，从 analysis_data_path
    指向的 JSON 文件中的 description 字段读取）。
    """
    import os
    import json as _json


    try:
        issues = list_dts_by_task(task_id)
        _attach_sources(issues)
    except Exception as e:
        log("DTS_API", f"list_by_task 查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"按任务查询问题单失败: {e}")

    from ...config_loader import get_reports_dir
    reports_dir = get_reports_dir()

    # 按 case_id 去重缓存，避免同 case 多条问题单重复读文件
    raw_report_cache: dict[str, str] = {}
    simplified = []
    for i in issues:
        case_id = i.get("case_id", "")
        if case_id not in raw_report_cache:
            raw_report = ""
            # 优先从 analysis_data_path 指向的 JSON 文件读 description 字段
            path = i.get("analysis_data_path") or ""
            if path:
                try:
                    file_path = os.path.join(reports_dir, path)
                    if os.path.exists(file_path):
                        with open(file_path, "r", encoding="utf-8") as f:
                            data = _json.loads(f.read())
                        raw_report = str(data.get("description") or "")
                except Exception as e:
                    log("DTS_API",
                        f"list_by_task 读取原始报告失败 case={case_id} "
                        f"path={path}: {e}")
            raw_report_cache[case_id] = raw_report
        simplified.append({
            "dts_id": i.get("dts_id", ""),
            "case_id": i.get("case_id", ""),
            "vuln_title": i.get("vuln_title", ""),
            "case_type": i.get("case_type", ""),
            "raw_report": raw_report_cache.get(case_id, ""),
        })
    return {"issues": simplified, "count": len(simplified)}


def _match_issue_by_llm(task_id: str, vuln_title: str,
                        vuln_description: str) -> dict | None:
    """用 LLM 在 task_id 下全部问题单中匹配与提交漏洞对应的问题单。

    当调用方未提供 dts_id/case_id（或提供但匹配不上）时，从该任务下所有
    问题单中，用 LLM 语义比对选出一个与提交的漏洞描述最匹配的问题单。

    Args:
        task_id: 原始数据任务 ID。
        vuln_title: 提交的漏洞标题。
        vuln_description: 提交的漏洞描述。

    Returns:
        匹配到的问题单 dict；无候选或 LLM 失败时返回 None。
    """

    try:
        candidates = list_dts_by_task(task_id)
    except Exception as e:
        log("DTS_API", f"regression LLM 匹配: 查询问题单失败: {e}")
        return None
    if not candidates:
        return None

    # 五要素卡片：待回归漏洞按文本缓存；候选问题单优先继承原 case 的卡片。
    submitted = {"vuln_title": vuln_title, "description": vuln_description}
    card_a = None
    cand_cards: list = [None] * len(candidates)
    try:
        from ..lifecycle.vuln_card import cards_for_cases
        cards = cards_for_cases([submitted])
        card_a = cards[0] if cards else None
        cand_cards = [_issue_card(c) for c in candidates]
    except Exception as e:
        log("DTS_API", f"regression 问题单五要素抽取失败(回退文本): {e}")

    # 构建候选列表供 LLM 选择
    cand_lines = []
    for i, c in enumerate(candidates):
        cand_lines.append(
            f"{i}. dts_id={c.get('dts_id')} | case_id={c.get('case_id')} "
            f"| case_type={c.get('case_type')} | title={c.get('vuln_title')}"
        )
        card = cand_cards[i] if i < len(cand_cards) else None
        if card is not None:
            cand_lines.append("   五要素:\n" + "\n".join(
                "     " + line for line in card.to_text().splitlines()))
    cand_prompt = "\n".join(cand_lines)

    sys_prompt = (
        "从候选问题单中选出与待回归漏洞是同一个漏洞的那个。\n"
        "同一漏洞：位置（漏洞点/sink）与根因（可控输入→缺失校验→危险操作）"
        "一致，且入口相近（有交集，或同模块/同业务域/同接口族）；"
        "入口属不同业务模块，或类型不同（如机机接口与 Web 界面）"
        "→ 不同漏洞。\n"
        "位置/入口/根因可能多值（分号/逗号/顿号分隔），按集合比较，"
        "任一命中即一致。\n"
        "位置或根因「未确认」不单独判不同；CWE 不作依据。\n"
        "只输出 JSON：{\"dts_id\": \"...\"}；无匹配输出 {\"dts_id\": \"\"}"
    )
    if card_a is not None:
        submitted_text = (
            f"待回归漏洞标题: {vuln_title or '（空）'}\n"
            f"待回归漏洞五要素:\n{card_a.to_text()}")
    else:
        submitted_text = (
            f"待回归漏洞标题: {vuln_title or '（空）'}\n"
            f"待回归漏洞描述: {vuln_description or '（空）'}")
    user_prompt = (
        f"{submitted_text}\n\n"
        f"候选问题单:\n{cand_prompt}"
    )

    try:
        from ..infra import llm as llm_mod
        result = llm_mod.chat_json(
            [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ],
            required_keys=["dts_id"],
            temperature=0,
        )
        dts_id = str(result.get("dts_id", "") or "").strip()
        if not dts_id:
            return None
        matched = get_dts_issue(dts_id)
        return matched
    except Exception as e:
        log("DTS_API", f"regression LLM 匹配失败: {e}")
        return None


def _safe_update_dts_issue(dts_id: str, fields: dict) -> bool:
    """update_dts_issue 的包装：把 DB 写入异常转成结构化 HTTP 错误。

    典型场景：replay_result 等列长度不足时抛 pymysql DataError，
    以前会变成未捕获的 ASGI 500，调用方只看到空响应、拿不到原因。
    """

    try:
        return update_dts_issue(dts_id, fields)
    except Exception as e:
        err = str(e)
        log("DTS_API",
            f"update_dts_issue 失败 dts_id={dts_id} err={err}")
        raise HTTPException(
            status_code=500,
            detail=f"更新问题单 '{dts_id}' 失败：{err}",
        ) from e


def _issue_card(issue: dict):
    """取问题单对应的五要素卡片：优先继承原 case，缺失再按问题单生成。

    回退材料用**原始报告全文**（analysis_data.description，漏洞的技术
    描述），而非 breakpoint_desc——后者是误报归因文本（"agent 该查没
    查/将配置声明当作部署事实"类语言），抽出的根因与提交侧的技术根因
    无法交集，曾连续误杀同一漏洞的回归（3D6E id=84、7D4B f310）。
    原始报告缺失时才退回 breakpoint_desc。
    实体键用 dts_issue_report 与旧 dts_issue（breakpoint_desc 材料）
    区分：旧绑定自然失效，按原始报告重新生成。
    """
    try:
        from ..lifecycle.vuln_card import (
            ensure_entity_card, get_entity_card)
        case_id = str(issue.get("case_id") or "").strip()
        if case_id:
            card = get_entity_card("baseline_case", case_id)
            if card is not None:
                return card
        dts_id = str(issue.get("dts_id") or "").strip()
        if not dts_id:
            return None
        raw = ""
        try:
            raw = str(
                (issue.get("analysis_data") or {}).get("description") or "")
        except Exception:
            raw = ""
        record = {
            "vuln_title": issue.get("vuln_title") or "",
            "description": raw or (issue.get("breakpoint_desc")
                                   or issue.get("root_cause") or ""),
        }
        return ensure_entity_card("dts_issue_report", dts_id, record)
    except Exception as e:
        log("DTS_API", f"问题单五要素卡片获取失败: {e}")
        return None


def _is_same_vulnerability(vuln_title: str, vuln_description: str,
                           issue: dict) -> tuple[bool | None, str]:
    """用 LLM 判断提交的漏洞与问题单的漏洞是否为同一个。

    回归上报必须先过一致性校验：只有同一漏洞才参与回归验证，
    不同漏洞直接拒绝、不写回问题单状态。

    优先用五要素卡片（入口/位置/根因锚点）比较；卡片生成失败时回退标题+描述。

    Returns:
        (same, reason)：
        - True=同一漏洞，允许参与回归；
        - False=不是同一漏洞，拒绝；
        - None=无法判定（LLM 失败等），拒绝，不保守放行。
    """

    issue_title = issue.get("vuln_title", "")
    issue_desc = (issue.get("breakpoint_desc")
                  or issue.get("root_cause") or "")
    submitted = {"vuln_title": vuln_title, "description": vuln_description}

    card_a = card_b = None
    try:
        from ..lifecycle.vuln_card import cards_for_cases
        cards = cards_for_cases([submitted])
        card_a = cards[0] if cards else None
        card_b = _issue_card(issue)
    except Exception as e:
        log("DTS_API", f"regression 五要素抽取失败(回退文本): {e}")

    # 全系统统一的"同一漏洞"口径：同一漏洞 = 同一漏洞点（位置/sink）
    # + 同一根因（数据流）；入口只是攻击向量，不作区分依据（同一漏洞可
    # 有多个入口）。多值字段按集合比较，任一命中即视为一致。
    sys_prompt = (
        "判断两个漏洞（A=提交待回归，B=问题单记录）是否为同一个漏洞。\n"
        "位置/入口/根因可能多值（分号/逗号/顿号分隔），按集合比较，"
        "任一命中即一致。\n"
        "同一漏洞，需同时满足：\n"
        "1. 位置有交集：同一漏洞点/sink；\n"
        "2. 根因有交集：同一条数据流（可控输入→缺失校验→危险操作）；\n"
        "3. 入口相近：有交集，或同模块/同业务域/同接口族；"
        "入口属不同业务模块，或类型不同（如机机接口与 Web 界面）"
        "→ 不同漏洞。\n"
        "不同漏洞：位置或根因无交集；或 A 标题声明的漏洞点与 A 材料、"
        "B 均无交集（材料自相矛盾）。\n"
        "位置或根因为「未确认」不单独判不同；CWE 不同不作依据。\n"
        "只输出 JSON：{\"same\": true 或 false, \"reason\": \"简要说明\"}"
    )
    if card_a is not None and card_b is not None:
        user_prompt = (
            f"漏洞A（提交待回归）标题: {vuln_title or '（空）'}\n"
            f"漏洞A五要素:\n{card_a.to_text()}\n\n"
            f"漏洞B（问题单记录）标题: {issue_title or '（空）'}\n"
            f"漏洞B五要素:\n{card_b.to_text()}"
        )
    else:
        user_prompt = (
            f"漏洞A（提交待回归）标题: {vuln_title or '（空）'}\n"
            f"漏洞A描述: {vuln_description or '（空）'}\n\n"
            f"漏洞B（问题单记录）标题: {issue_title or '（空）'}\n"
            f"漏洞B描述: {issue_desc or '（空）'}"
        )
    try:
        from ..infra import llm as llm_mod
        result = llm_mod.chat_json(
            [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ],
            required_keys=["same"],
            temperature=0,
        )
        same = result.get("same")
        reason = str(result.get("reason") or "")
        return bool(same), reason
    except Exception as e:
        log("DTS_API", f"regression 漏洞一致性判断失败: {e}")
        return None, f"一致性判断失败: {e}"


def _locate_issue(req: "RegressionVerifyRequest") -> tuple[dict | None, str]:
    """仅用 DB 定位问题单（不调 LLM，毫秒级）。

    Returns:
        (issue, match_method)；未命中时 issue 为 None、match_method 为空串。
    """
    if req.dts_id:
        issue = get_dts_issue(req.dts_id)
        if issue is not None:
            return issue, "dts_id"
        return None, ""
    if req.case_id:
        issues = list_dts_by_case(req.case_id)
        if issues:
            # 同 case 可能多条问题单，取最新一条（list_dts_by_case 按 created_at ASC）
            issue = issues[-1]
            req.dts_id = issue.get("dts_id", "")  # 回填 dts_id 供后续使用
            return issue, "case_id"
        return None, ""
    return None, ""


def _apply_verification(issue: dict, req: "RegressionVerifyRequest",
                        match_method: str, same: bool | None = True,
                        same_reason: str = "",
                        result_id: int | None = None,
                        caller_service: str = "") -> dict:
    """根据 is_vulnerable（及一致性判定）更新问题单并写回归历史。

    回归验证是针对漏洞（case_id）的，不是针对单条问题单的。按 case_id
    批量刷新全部同 case_id 的问题单（跨 evaluation），确保同一漏洞的
    回归状态在所有评测中一致。

    Args:
        same: True=同一漏洞，允许回归；False=不是同一漏洞，拒绝；
              None=无法判定，拒绝。拒绝时不写回问题单状态，只留回归记录。
        same_reason: 一致性判断的说明，写入拒绝原因。
        result_id: 若已有「判定中」的占位记录，则原地补全而不是新增。
    """

    dts_id = req.dts_id or issue.get("dts_id", "")
    case_id = req.case_id or issue.get("case_id", "")

    # 一致性校验不过：直接拒绝，不参与回归测试。
    # 不更新问题单的 status/replay_result，避免把「另一个漏洞」的结论
    # 写成本单的回归结果；只在回归历史里留一条 rejected 记录。
    if same is not True:
        import json as _json
        if same is False:
            replay_result = "not_same_vulnerability"
            message = "提交的漏洞与问题单不是同一漏洞，已拒绝，不参与回归"
        else:
            replay_result = "same_vulnerability_unknown"
            message = "无法判定提交的漏洞与问题单是否为同一漏洞，已拒绝，不参与回归"
        if same_reason:
            message = f"{message}：{same_reason}"
        message = message[:500]
        replay_payload = {
            "task_id": req.task_id,
            "case_id": case_id,
            "vuln_title": req.vuln_title,
            "vuln_description": req.vuln_description,
            "is_vulnerable": req.is_vulnerable,
            "verdict": req.verdict or "",
            "result": replay_result,
            "message": message,
            "caller_service": caller_service or "unknown",
            "same_vulnerability": False if same is False else None,
        }
        replay_data = _json.dumps(replay_payload, ensure_ascii=False)
        if result_id is not None:
            update_regression_result(
                result_id, replay_result, "rejected", message, replay_data)
        else:
            insert_regression_result(
                dts_id, req.task_id, case_id, match_method, req.is_vulnerable,
                replay_result, "rejected", message, req.vuln_title, replay_data)
        log("DTS_API",
            f"regression_verify: 一致性校验未通过，拒绝回归 "
            f"dts_id={dts_id} same={same} reason={same_reason}")
        return {
            "dts_id": dts_id,
            "updated_dts_ids": [],
            "case_id": case_id,
            "task_id": req.task_id,
            "vuln_title": req.vuln_title,
            "vuln_description": req.vuln_description,
            "is_vulnerable": req.is_vulnerable,
            "result": replay_result,
            "status": "rejected",
            "message": message,
            "match_method": match_method,
            "same_vulnerability": False if same is False else None,
            "issue": get_dts_issue(dts_id) or issue,
        }

    # 人工审核（is_vulnerable=null）：回归方 verdict 为 MANUAL_REVIEW，
    # 未出漏洞/非漏洞结论。一致性校验已通过（same=True），但结论未定，
    # 不写回问题单状态、不参与回归结论计算，只留一条 manual_review
    # 回归记录，等人工审视后再定。
    if req.is_vulnerable is None:
        import json as _json
        replay_result = "pending_manual_review"
        message = "回归方判定为人工审核（未出漏洞/非漏洞结论），待人工审视"
        replay_payload = {
            "task_id": req.task_id,
            "case_id": case_id,
            "vuln_title": req.vuln_title,
            "vuln_description": req.vuln_description,
            "is_vulnerable": None,
            "verdict": req.verdict or "",
            "result": replay_result,
            "message": message,
            "caller_service": caller_service or "unknown",
            "same_vulnerability": True,
        }
        replay_data = _json.dumps(replay_payload, ensure_ascii=False)
        if result_id is not None:
            update_regression_result(
                result_id, replay_result, "manual_review", message, replay_data)
        else:
            insert_regression_result(
                dts_id, req.task_id, case_id, match_method, None,
                replay_result, "manual_review", message, req.vuln_title,
                replay_data)
        log("DTS_API",
            f"regression_verify: 人工审核（MANUAL_REVIEW），待人工审视 "
            f"dts_id={dts_id} task_id={req.task_id}")
        return {
            "dts_id": dts_id,
            "updated_dts_ids": [],
            "case_id": case_id,
            "task_id": req.task_id,
            "vuln_title": req.vuln_title,
            "vuln_description": req.vuln_description,
            "is_vulnerable": None,
            "result": replay_result,
            "status": "manual_review",
            "message": message,
            "match_method": match_method,
            "same_vulnerability": True,
            "issue": get_dts_issue(dts_id) or issue,
        }

    # 误报与漏报的「已消除」方向相反：
    #   FP：agent 不再上报（is_vulnerable=False）→ 误报已消除
    #   FN：agent 现在上报（is_vulnerable=True）→ 漏报已消除
    is_fn = str(issue.get("case_type") or "FP").upper() == "FN"
    claimed_eliminated = bool(req.is_vulnerable) if is_fn else (not req.is_vulnerable)

    if not claimed_eliminated:
        new_status = "failed"
        if is_fn:
            replay_result = "still_missed"
            message = "漏洞仍未被上报，漏报未消除"
        else:
            replay_result = "still_vulnerable"
            message = "漏洞仍然存在，误报未消除"
    elif not same:
        new_status = "failed"
        replay_result = "still_missed" if is_fn else "still_vulnerable"
        message = "提交的漏洞与问题单漏洞不一致，回归不通过"
    else:
        new_status = "passed"
        if is_fn:
            replay_result = "false_negative_resolved"
            message = "漏报已消除，漏洞已正确上报"
        else:
            replay_result = "false_positive_resolved"
            message = "漏洞已消除，误报已修复"

    import json as _json
    replay_payload = {
        "task_id": req.task_id,
        "case_id": case_id,
        "vuln_title": req.vuln_title,
        "vuln_description": req.vuln_description,
        "is_vulnerable": req.is_vulnerable,
        "verdict": req.verdict or "",
        "result": replay_result,
        "message": message,
        "caller_service": caller_service or "unknown",
    }
    if not same:
        replay_payload["same_vulnerability"] = False
    replay_data = _json.dumps(replay_payload, ensure_ascii=False)

    # 按 case_id 批量更新全部问题单（跨 evaluation）
    updated_ids = update_dts_issues_by_case_id(case_id, {
        "status": new_status,
        "replay_eval_id": req.task_id,
        "replay_result": replay_result,
        "replay_data": replay_data,
    })
    if not updated_ids:
        # case_id 无匹配行，回退到按 dts_id 单条更新
        success = _safe_update_dts_issue(dts_id, {
            "status": new_status,
            "replay_eval_id": req.task_id,
            "replay_result": replay_result,
            "replay_data": replay_data,
        })
        if not success:
            raise HTTPException(status_code=404, detail=f"问题单 '{dts_id}' 不存在")
        updated_ids = [dts_id]

    # 给每条被更新的问题单写回归历史（追加，不覆盖）
    for did in updated_ids:
        if did == dts_id and result_id is not None:
            # 主问题单已有占位记录，原地补全
            update_regression_result(result_id, replay_result, new_status,
                                     message, replay_data)
        else:
            insert_regression_result(
                did, req.task_id, case_id, match_method, req.is_vulnerable,
                replay_result, new_status, message, req.vuln_title, replay_data,
            )

    # 最终结论按「最近一小时、以提交时间计」重算：
    # 窗口内只要有一次 passed，问题单就是 passed；否则取窗口内最新一次。
    # 这样并发/重试时，后完成的旧请求不会覆盖新提交的通过结果。
    effective = None
    for did in updated_ids:
        eff = get_effective_regression(did)
        if not eff:
            continue
        _safe_update_dts_issue(did, {
            "status": eff["status"],
            "replay_result": eff["replay_result"],
            "replay_eval_id": eff["replay_eval_id"] or None,
            "replay_data": eff["replay_data"] or None,
        })
        if did == dts_id:
            effective = eff

    # 响应必须与问题单最终落库状态一致：窗口内已有 passed 时，
    # 本次 failed 提交不会覆盖它，返回给调用方的也应是 passed。
    final_status = (effective or {}).get("status") or new_status
    final_result = (effective or {}).get("replay_result") or replay_result
    final_message = (effective or {}).get("message") or message

    updated = get_dts_issue(dts_id)
    log("DTS_API",
        f"regression_verify: case_id={case_id}, dts_id={dts_id}, "
        f"task_id={req.task_id}, match_method={match_method}, "
        f"is_vulnerable={req.is_vulnerable}, same={same} → {new_status}, "
        f"updated_ids={updated_ids}")
    return {
        "dts_id": dts_id,
        "updated_dts_ids": updated_ids,
        "case_id": case_id,
        "task_id": req.task_id,
        "vuln_title": req.vuln_title,
        "vuln_description": req.vuln_description,
        "is_vulnerable": req.is_vulnerable,
        "result": final_result,
        "status": final_status,
        "message": final_message,
        "match_method": match_method,
        "issue": updated,
    }


def _run_regression_async(req: "RegressionVerifyRequest", issue: dict | None,
                          match_method: str, result_id: int | None,
                          caller_service: str = "") -> dict | None:
    """执行需要 LLM 的回归验证（匹配 + 一致性判断），完成后更新问题单。

    返回最终响应 dict；定位失败等无法完成时返回 None。
    失败时会把占位历史记录标记为 error，避免前端一直显示「判定中」。
    """

    try:
        if issue is None:
            log("DTS_API",
                f"regression_verify(async): dts_id/case_id 未命中，LLM 匹配 "
                f"task_id={req.task_id}")
            issue = _match_issue_by_llm(
                req.task_id, req.vuln_title, req.vuln_description)
            if issue is None:
                log("DTS_API",
                    f"regression_verify(async): 问题单定位失败，无法更新 "
                    f"task_id={req.task_id} dts_id={req.dts_id or ''} "
                    f"case_id={req.case_id or ''}")
                return None
            match_method = "llm"
            req.dts_id = issue.get("dts_id", "")
            if issue.get("task_id", "") != req.task_id:
                log("DTS_API",
                    f"regression_verify(async): task_id 不匹配，终止 "
                    f"dts_id={req.dts_id}")
                return None

        # 只要带漏洞信息就先做一致性判断：不是同一漏洞直接拒绝，
        # 不参与回归测试（与声称「已消除 / 未消除」方向无关）。
        same: bool | None = True
        same_reason = ""
        if req.vuln_title or req.vuln_description:
            same, same_reason = _is_same_vulnerability(
                req.vuln_title, req.vuln_description, issue)
        return _apply_verification(
            issue, req, match_method, same, same_reason=same_reason,
            result_id=result_id, caller_service=caller_service)
    except HTTPException as he:
        log("DTS_API",
            f"regression_verify(async) 终止 dts_id={req.dts_id}: {he.detail}")
        if result_id is not None:
            update_regression_result(result_id, "", "error", f"判定失败：{he.detail}", "")
        return None
    except Exception as e:
        err = str(e)
        log("DTS_API",
            f"regression_verify(async) 失败 dts_id={req.dts_id}: {err}")
        if result_id is not None:
            update_regression_result(result_id, "", "error", f"判定失败：{err}", "")
        return None


# 回归验证的 LLM 工作线程池。接口最多阻塞 REGRESSION_BLOCK_SECONDS 秒，
# 超时后任务继续在后台跑完并更新问题单。
# 池大小由系统配置 regression_workers 控制，配置变化时自动重建。
_regression_pool: ThreadPoolExecutor | None = None
_regression_pool_size = 0
_regression_pool_lock = threading.Lock()


def _get_regression_pool() -> ThreadPoolExecutor:
    global _regression_pool, _regression_pool_size
    size = max(1, int(_conc_get("regression_workers") or 8))
    with _regression_pool_lock:
        if _regression_pool is None or _regression_pool_size != size:
            if _regression_pool is not None:
                # 旧池不再接收新任务；已在跑的任务继续完成
                _regression_pool.shutdown(wait=False)
            _regression_pool = ThreadPoolExecutor(
                max_workers=size, thread_name_prefix="dts-regression")
            _regression_pool_size = size
            log("DTS_API", f"回归验证线程池重建: max_workers={size}")
        return _regression_pool


REGRESSION_BLOCK_SECONDS = 280


@router.post("/regression-verify")
def regression_verify(req: RegressionVerifyRequest, request: Request):
    """回归验证：判断误报是否消除。

    输入原始数据的任务 ID、问题单 ID（或 case_id），以及对应漏洞的标题、
    描述和是否漏洞判定：

    - 误报（FP）：is_vulnerable=false 表示漏洞已消除（误报已修复）→ passed；
      is_vulnerable=true 表示漏洞仍然存在 → failed
    - 漏报（FN）：is_vulnerable=true 表示漏洞已上报（漏报已消除）→ passed；
      is_vulnerable=false 表示漏洞仍未被上报 → failed
    - 人工审核：is_vulnerable=null 表示回归方 verdict 为 MANUAL_REVIEW、
      未出漏洞/非漏洞结论 → status=manual_review、result=
      pending_manual_review，不写回问题单状态、不参与回归结论计算，
      待人工审视后再定

    同一漏洞校验：只要请求带 vuln_title/vuln_description，就先判断提交的
    漏洞与问题单是否为同一个；不是同一漏洞（或无法判定）直接拒绝，
    status=rejected、result=not_same_vulnerability，不写回问题单状态，
    也不参与回归结论计算。

    定位问题单：dts_id 与 case_id 二选一，同时填写时优先 dts_id；
    两者都未填或都匹配不上时，用 LLM 在 task_id 下全部问题单中比对匹配。

    **超时语义**：涉及 LLM 的路径（LLM 匹配、漏洞一致性比对）最多阻塞
    ``REGRESSION_BLOCK_SECONDS``（280s）。在时限内算完 → 直接返回最终结论；
    超过时限 → 返回 ``status="evaluating"``（不给结论），LLM 判定在后台
    继续，完成后更新问题单与回归历史。调用方可轮询
    ``GET /api/v2/dts/{dts_id}`` 的 ``regression_history`` 查看结果。

    纯 DB 路径（dts_id/case_id 直接命中且未提交漏洞信息）始终同步返回。

    回归方标识：请求体不带 agent 身份，服务端在收到请求时把来源 IP
    反查为 k8s service 名（去掉 .<ns>.svc.<cluster-domain> 后取最后一段），
    写入 replay_data.caller_service。必须在请求时同步解析——Pod 删除后
    PTR 记录消失、IP 也会复用，事后反查会失真。
    """


    # 回归方：请求发生时立即解析来源 IP 对应的 k8s service 名，
    # 事后 Pod 删除/IP 复用都会让反查失真。
    caller_service = _caller_service(request)

    # ── 1. 纯 DB 定位（毫秒级） ──
    issue, match_method = _locate_issue(req)

    # 既没给 dts_id/case_id，也没给可用于 LLM 匹配的漏洞信息 → 直接 400
    if issue is None and not req.dts_id and not req.case_id \
            and not (req.vuln_title or req.vuln_description):
        raise HTTPException(
            status_code=400,
            detail="dts_id 与 case_id 至少填一个（或提供可匹配的漏洞信息）",
        )

    # ── 2. 已定位时先做快速校验：不匹配立即返回，不进后台 ──
    if issue is not None:
        if issue.get("task_id", "") != req.task_id:
            raise HTTPException(
                status_code=400,
                detail=f"task_id 不匹配：问题单的 task_id='{issue.get('task_id', '')}' "
                       f"≠ 请求的 task_id='{req.task_id}'",
            )
        if req.dts_id and req.case_id \
                and issue.get("case_id", "") != req.case_id:
            raise HTTPException(
                status_code=400,
                detail=f"case_id 不匹配：问题单的 case_id='{issue.get('case_id', '')}' "
                       f"≠ 请求的 case_id='{req.case_id}'",
            )

    # ── 3. 纯 DB 路径：同步给出结论 ──
    # 只有「问题单未定位」或「带漏洞信息」才需要 LLM：
    # 带漏洞信息时必须先做同一漏洞一致性校验，不同漏洞直接拒绝；
    # 完全不带漏洞信息（仅 dts_id/case_id）才走纯 DB 路径。
    needs_llm = (issue is None) or bool(
        req.vuln_title or req.vuln_description)
    if not needs_llm:
        return _apply_verification(issue, req, match_method,
                                   caller_service=caller_service)

    # ── 4. 需要 LLM：先落一条「判定中」记录，最多阻塞 280s 等结果 ──
    result_id = None
    dts_id = req.dts_id or ""
    if issue is not None:
        dts_id = issue.get("dts_id", "") or dts_id
        result_id = insert_regression_result(
            dts_id, req.task_id, req.case_id, match_method, req.is_vulnerable,
            "", "evaluating", "回归验证处理中，请稍后查询", req.vuln_title, "",
        )

    future = _get_regression_pool().submit(
        _run_regression_async, req, issue, match_method, result_id,
        caller_service)

    try:
        final = future.result(timeout=REGRESSION_BLOCK_SECONDS)
    except FuturesTimeoutError:
        final = None
        log("DTS_API",
            f"regression_verify: LLM 判定超过 {REGRESSION_BLOCK_SECONDS}s，"
            f"转入后台 dts_id={dts_id or '(待匹配)'} task_id={req.task_id}")

    if final is not None:
        return final

    log("DTS_API",
        f"regression_verify: 返回判定中 dts_id={dts_id or '(待匹配)'} "
        f"task_id={req.task_id} match_method={match_method or '(待 LLM 匹配)'}")
    return {
        "dts_id": dts_id,
        "task_id": req.task_id,
        "vuln_title": req.vuln_title,
        "vuln_description": req.vuln_description,
        "is_vulnerable": req.is_vulnerable,
        "result": "",
        "status": "evaluating",
        "message": "回归验证处理中，请稍后查询问题单状态",
        "match_method": match_method,
        "issue": issue,
    }


@router.get("/{dts_id}")
def get_issue(dts_id: str):
    """获取单个问题单详情。"""
    issue = get_dts_issue(dts_id)
    if issue is None:
        raise HTTPException(status_code=404, detail=f"问题单 '{dts_id}' 不存在")
    _attach_sources([issue])
    return issue


# 冲突裁决四选一 → (cause_code, responsibility) 联动。
# vuln_stands（漏洞成立·默认方向）不改暂记 cause——裁决结论本身即含义。
_ADJUDICATION_LINK = {
    "agent_should_have_queried": ("A", "agent"),
    "knowledge_wrong": ("G", "knowledge"),
    "knowledge_missing": ("C", "knowledge"),
    "vuln_stands": (None, None),
}


def _is_conflict_adjudication_issue(issue: dict) -> bool:
    """该单是否为 L4 冲突裁决合成单（hypotheses 含 _kb_conflict_primary 标记）。"""
    raw = issue.get("hypotheses")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            return False
    if not isinstance(raw, list):
        return False
    return any(isinstance(h, dict) and h.get("_kb_conflict_primary")
               for h in raw)


@router.put("/{dts_id}")
def update_issue(dts_id: str, update: DTSUpdate):
    """更新问题单（root_cause / solution / status 等）。

    status 合法值：open（未关闭）/ passed（回归通过）/ failed（回归不通过）/
    unattributable（无法归因：全部线索被人工否定且标注信息不全——
    补标注后重新分析再重新开启）/ no_regression（无回归关单：不经回归
    验证直接关闭，**必须**携带 close_reason 关单原因）。

    冲突裁决单（知识证据与人工标注矛盾，hypotheses 含 _kb_conflict_primary）
    关闭（passed / no_regression）时**必须先完成裁决**：
    adjudication 四选一 + 业务佐证 close_reason——否则单上写着「须裁决」
    却被直接关掉，裁决流程被跳过。裁决结论联动更新 cause_code/responsibility：
    ①该查没查→A/agent；②知识有误→G/knowledge；③知识缺失→C/knowledge；
    ④漏洞成立（无佐证默认方向，举证责任在标注方）不改暂记 cause。
    unattributable（无法归因）不在门禁内——其语义即「标注信息不全、待
    标注方补充后重新开启」，标注不足正是入口条件，不得被裁决要求堵死。
    回归验证端点（regression-verify）不受此门禁——回归通过自带 replay 证据。
    """
    existing = get_dts_issue(dts_id)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"问题单 '{dts_id}' 不存在")

    updates = update.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    if "status" in updates and updates["status"] not in (
            "open", "passed", "failed", "unattributable", "no_regression",
            "invalid"):
        raise HTTPException(
            status_code=400,
            detail=f"非法状态 '{updates['status']}'，合法值："
                   f"open/passed/failed/unattributable/no_regression/invalid")

    # 冲突裁决单：关闭（passed / no_regression）前必须完成裁决（四选一
    # + 业务佐证）。在通用 no_regression 关单原因校验之前执行——冲突单的
    # 关单原因由裁决规则约束（①②③必填佐证；④默认方向自动填结论）。
    # unattributable（无法归因）**不在门禁内**：它的语义就是"人工确认信息
    # 不全、待标注方补充后重新开启"——标注不足恰是其入口条件，此时要求
    # 裁决（需要业务佐证）会把它堵死，无法标记待补充。
    if updates.get("status") in ("passed", "no_regression") \
            and _is_conflict_adjudication_issue(existing):
        adj = str(updates.get("adjudication") or "").strip()
        if not adj:
            raise HTTPException(
                status_code=400,
                detail="该单为知识矛盾裁决单，关闭前必须先完成裁决"
                       "（adjudication：agent_should_have_queried 该查没查 / "
                       "knowledge_wrong 知识有误 / knowledge_missing 知识缺失 / "
                       "vuln_stands 漏洞成立）并提供业务佐证（close_reason）")
        if adj not in _ADJUDICATION_LINK:
            raise HTTPException(
                status_code=400, detail=f"非法裁决结论 '{adj}'，"
                f"合法值：{'/'.join(_ADJUDICATION_LINK)}")
        if adj != "vuln_stands" and \
                not str(updates.get("close_reason") or "").strip():
            raise HTTPException(
                status_code=400,
                detail="冲突裁决关闭必须填写业务佐证（close_reason）")
        if adj == "vuln_stands" and \
                not str(updates.get("close_reason") or "").strip():
            # 默认方向也要落结论，避免空关单原因
            updates["close_reason"] = (
                "无业务佐证支持误报前提——默认漏洞成立，请到漏洞中心改标注")
        cause, resp = _ADJUDICATION_LINK[adj]
        if cause:
            updates["cause_code"] = cause
            updates["responsibility"] = resp
        updates["adjudication"] = adj

    if updates.get("status") == "no_regression":
        if not str(updates.get("close_reason") or "").strip():
            raise HTTPException(
                status_code=400,
                detail="无回归关单必须填写关单原因（close_reason）")
    if updates.get("status") == "open":
        # 重新开启时清除旧关单原因与裁决结论（避免遗留误导），显式传入则尊重
        updates.setdefault("close_reason", None)
        updates.setdefault("adjudication", None)

    success = _safe_update_dts_issue(dts_id, updates)
    if not success:
        raise HTTPException(status_code=500, detail=f"更新问题单 '{dts_id}' 失败")

    return get_dts_issue(dts_id)


class DTSRegenerateRequest(BaseModel):
    """问题单重生成请求体。"""
    evaluation_id: str


@router.post("/regenerate")
def regenerate_issues(req: DTSRegenerateRequest):
    """按最新生成规则重生成某评测的问题单，并定向清理不再生成的旧行。

    历史问题单的清理方式是**重跑生成**而非直接删库：

    1. 数据源：``{reports_dir}/{eid}_debug_root_cause.json`` 的 ``results``
       （根因分析的持久化产物）——不重跑 LLM 压缩/合并/L4（昂贵且会漂移），
       只重跑「因果链分析 + 问题单生成」（纯程序逻辑 + 最新生成规则）。
    2. 生成：``_run_causal_chain``（CausalChainAnalyzer + generate_dts_issues
       + upsert_dts_issues）。UPSERT 按 (evaluation_id, case_id) 更新存活行，
       dts_id / 回归记录 / 人工确认保持不变。
    3. 定向清理：重生成后，该评测下 case 属于分类跳过（其他非平台工具原因 /
       模型幻觉且无可落地修复方）而 **不再生成**的旧行——先备份到
       ``{eid}_dts_stale_backup_{ts}.json`` 再删除（连带回归记录）。
       证据不足等其他「无单」原因的旧行不删（历史语义保留）。
       清理在 ``_run_causal_chain`` 内完成（``cleanup_stale_dts_issues``），
       与重跑评测共用同一路径——重跑评测同样会清理这类旧行。

    注意：报告文件是冻结快照，重生成只更新 DB 与分析数据文件；生命周期报告
    段的 dts_case_ids / skipped 清单不随之刷新，需重跑评测才更新。
    """
    import json as _json
    import os as _os

    from ...config_loader import get_reports_dir
    from ..persistence.dts_repo import list_dts_issues
    from ..pipeline.orchestrator import Orchestrator

    evaluation_id = str(req.evaluation_id or "").strip()
    if not evaluation_id:
        raise HTTPException(status_code=400, detail="evaluation_id 不能为空")

    reports_dir = get_reports_dir()
    debug_path = _os.path.join(reports_dir,
                               f"{evaluation_id}_debug_root_cause.json")
    if not _os.path.exists(debug_path):
        raise HTTPException(
            status_code=404,
            detail=f"评测 '{evaluation_id}' 无根因分析持久化数据"
                   f"（{debug_path} 不存在），无法重生成",
        )
    try:
        with open(debug_path, "r", encoding="utf-8") as f:
            root_cause_results = _json.loads(f.read()).get("results") or []
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"读取根因分析数据失败: {e}") from e
    if not root_cause_results:
        raise HTTPException(
            status_code=422,
            detail=f"评测 '{evaluation_id}' 根因分析结果为空，无可重生成数据")

    # task_id：沿用该评测现有问题单的取值（同一评测内一致）
    existing_rows, _ = list_dts_issues(evaluation_id=evaluation_id, limit=1)
    task_id = (existing_rows[0].get("task_id", "") if existing_rows else "") or ""

    # ── 重跑因果链 + 问题单生成（最新规则）──
    # 定向清理在 _run_causal_chain 内完成（重跑评测共用同一路径），
    # 结果挂在 causal_chain["dts_stale_cleanup"]。
    try:
        causal_chain = Orchestrator()._run_causal_chain(
            root_cause_results, evaluation_id=evaluation_id,
            reports_dir=reports_dir, task_id=task_id,
        )
    except Exception as e:
        log("DTS_API", f"regenerate: 重跑失败 eval={evaluation_id}: {e}")
        raise HTTPException(status_code=500,
                             detail=f"重生成问题单失败: {e}") from e
    generated_case_ids = {
        str(c) for c in causal_chain.get("dts_case_ids", []) if c}
    cleanup = causal_chain.get("dts_stale_cleanup") or {}

    return {
        "evaluation_id": evaluation_id,
        "regenerated": len(generated_case_ids),
        "deleted_issues": cleanup.get("deleted_issues", 0),
        "deleted_regression_results": cleanup.get(
            "deleted_regression_results", 0),
        "stale_case_ids": cleanup.get("stale_case_ids", []),
        "backup_path": cleanup.get("backup_path"),
    }


class HypothesisConfirmRequest(BaseModel):
    """假定线索根因确认请求体。"""
    hypothesis_key: str
    is_root: bool
    cause_code: str = ""
    agent_type: str = ""
    project_id: str = ""
    project_name: str = ""
    note: str = ""


@router.post("/{dts_id}/confirm-hypothesis")
def confirm_hypothesis(dts_id: str, req: HypothesisConfirmRequest):
    """确认某条假定线索是根因 / 非根因，结果存 DB 供看板统计。

    hypothesis_confirmations 结构：
    {
      "<hypothesis_key>": {
        "is_root": true/false,
        "cause_code": "A-K",
        "agent_type": "turing/webvuln_verify/...",
        "project_id": "...",
        "project_name": "...",
        "note": "...",
        "confirmed_at": "ISO 时间"
      },
      ...
    }
    """
    import json
    from datetime import datetime

    issue = get_dts_issue(dts_id)
    if issue is None:
        raise HTTPException(status_code=404, detail=f"问题单 '{dts_id}' 不存在")

    hc = issue.get("hypothesis_confirmations") or {}
    hc[req.hypothesis_key] = {
        "is_root": req.is_root,
        "cause_code": req.cause_code,
        "agent_type": req.agent_type,
        "project_id": req.project_id,
        "project_name": req.project_name,
        "note": req.note,
        "confirmed_at": datetime.now().isoformat(),
    }

    success = _safe_update_dts_issue(dts_id, {
        "hypothesis_confirmations": json.dumps(hc, ensure_ascii=False),
    })
    if not success:
        raise HTTPException(status_code=500, detail=f"确认假定线索 '{dts_id}' 失败")

    return get_dts_issue(dts_id)
