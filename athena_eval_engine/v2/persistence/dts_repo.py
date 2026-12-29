"""问题单持久化模块。

DB CRUD 操作，短连接 + 重试模式（v2/infra/db_utils.py）。
表：dts_issue（由 migration 010 创建）。
"""
from __future__ import annotations

import json
import time

import pymysql

from ..infra.database import connect
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log, log_to_file

# ── 字段顺序（与 INSERT SQL 列顺序一致）──

_FIELD_ORDER = (
    "dts_id", "evaluation_id", "task_id", "case_id", "vuln_title", "agent_type",
    "case_type", "cause_code", "breakpoint_level",
    "breakpoint_desc", "evidence_uri",
    "root_cause", "solution", "hypotheses", "label_quality", "analysis_data_path",
    "session_chains",
    "replay_eval_id", "replay_result", "replay_data",
    "status", "responsibility", "hypothesis_confirmations",
)

_INSERT_SQL = (
    "INSERT INTO dts_issue ("
    "  dts_id, evaluation_id, task_id, case_id, vuln_title, agent_type,"
    "  case_type, cause_code, breakpoint_level,"
    "  breakpoint_desc, evidence_uri,"
    "  root_cause, solution, hypotheses, label_quality, analysis_data_path,"
    "  session_chains,"
    "  replay_eval_id, replay_result, replay_data,"
    "  status, responsibility, hypothesis_confirmations"
    ") VALUES ("
    "  %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,"
    "  %s, %s, %s, %s, %s, %s, %s"
    ") ON DUPLICATE KEY UPDATE"
    "  vuln_title=VALUES(vuln_title),"
    "  cause_code=VALUES(cause_code), breakpoint_level=VALUES(breakpoint_level),"
    "  breakpoint_desc=VALUES(breakpoint_desc), evidence_uri=VALUES(evidence_uri),"
    "  root_cause=VALUES(root_cause), solution=VALUES(solution),"
    "  hypotheses=VALUES(hypotheses), label_quality=VALUES(label_quality),"
    "  analysis_data_path=VALUES(analysis_data_path),"
    "  session_chains=VALUES(session_chains),"
    "  agent_type=VALUES(agent_type), case_type=VALUES(case_type),"
    # 失效单重新生成（标注翻转回来）→ 清空失效标记并重新打开。
    # 赋值顺序：先按旧 status 清 invalid_*，最后再改 status（MySQL 左到右求值）。
    "  invalid_reason=IF(status='invalid', NULL, invalid_reason),"
    "  invalidated_at=IF(status='invalid', NULL, invalidated_at),"
    "  status=IF(status='invalid', 'open', status),"
    "  responsibility=VALUES(responsibility)"
)

# 列名→查询返回索引的映射（list_dts_issues / get_dts_issue 使用）
_SELECT_COLUMNS = (
    "d.dts_id, d.evaluation_id, d.task_id, d.case_id, d.vuln_title, d.agent_type,"
    " d.case_type, d.cause_code, d.breakpoint_level,"
    " d.breakpoint_desc, d.evidence_uri,"
    " d.root_cause, d.solution, d.hypotheses, d.label_quality, d.analysis_data_path,"
    " d.session_chains,"
    " d.replay_eval_id, d.replay_result, d.replay_data,"
    " d.status, d.responsibility, d.hypothesis_confirmations, d.close_reason,"
    " d.adjudication, d.invalid_reason, d.invalidated_at,"
    " d.created_at, d.updated_at, d.closed_at,"
    " e.evaluation_name"
)

# JOIN evaluation 表获取评测名称
_FROM_JOIN = " dts_issue d LEFT JOIN evaluation e ON d.evaluation_id = e.evaluation_id"

# 列表页专用精简列：不取 session_chains(MEDIUMTEXT)/breakpoint_desc/root_cause/
# solution/hypotheses/replay_data 等大字段——列表只展示标题/类型/状态/质量。
# analysis_data_path 仅用于读分析文件补「人工确认信息」（标注理由/终审者）。
_LIST_COLUMNS = (
    "d.dts_id, d.evaluation_id, d.task_id, d.case_id, d.vuln_title, d.agent_type,"
    " d.case_type, d.cause_code, d.breakpoint_level, d.label_quality,"
    " d.status, d.responsibility, d.close_reason, d.invalid_reason,"
    " d.analysis_data_path,"
    " d.created_at, d.updated_at, d.closed_at,"
    " e.evaluation_name"
)

_LIST_KEYS = (
    "dts_id", "evaluation_id", "task_id", "case_id", "vuln_title", "agent_type",
    "case_type", "cause_code", "breakpoint_level", "label_quality",
    "status", "responsibility", "close_reason", "invalid_reason",
    "analysis_data_path",
    "created_at", "updated_at", "closed_at",
    "evaluation_name",
)


# ---------------------------------------------------------------------------
# DB 连接重试（从 v2/infra/db_utils.py 导入）
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 行解析辅助
# ---------------------------------------------------------------------------

def _row_to_dict(row) -> dict:
    """将 SELECT 行转换为 dict。"""
    keys = (
        "dts_id", "evaluation_id", "task_id", "case_id", "vuln_title", "agent_type",
        "case_type", "cause_code", "breakpoint_level",
        "breakpoint_desc", "evidence_uri",
        "root_cause", "solution", "hypotheses", "label_quality", "analysis_data_path",
        "session_chains",
        "replay_eval_id", "replay_result", "replay_data",
        "status", "responsibility", "hypothesis_confirmations", "close_reason",
        "adjudication", "invalid_reason", "invalidated_at",
        "created_at", "updated_at", "closed_at",
        "evaluation_name",
    )
    return {k: row[i] for i, k in enumerate(keys)}


def _row_to_list_dict(row) -> dict:
    """列表查询精简列 → dict。"""
    return {k: row[i] for i, k in enumerate(_LIST_KEYS)}


# ---------------------------------------------------------------------------
# 公开 API
# ---------------------------------------------------------------------------

def delete_dts_issues_by_ids(dts_ids: list[str],
                             evaluation_id: str = "") -> dict:
    """按 dts_id 批量删除问题单及关联回归记录。

    用于重生成问题单后清理「按新规则不再生成」的旧行：UPSERT 只更新
    存活行，消失的旧行不会自动删除，需要显式清理。

    删除范围：
    - dts_issue：主表行；
    - dts_regression_result：按 dts_id 关联的回归验证历史（防孤儿行）。

    Args:
        dts_ids: 待删除的问题单 ID 列表。
        evaluation_id: 评测 ID（仅用于日志）。

    Returns:
        {"deleted_issues": int, "deleted_regression_results": int,
         "dts_ids": [...]}
    """
    ids = [str(d) for d in (dts_ids or []) if d]
    if not ids:
        return {"deleted_issues": 0, "deleted_regression_results": 0,
                "dts_ids": []}

    def _do_delete(cur):
        placeholders = ",".join(["%s"] * len(ids))
        cur.execute(
            f"DELETE FROM dts_regression_result "
            f"WHERE dts_id IN ({placeholders})", ids)
        regression_deleted = cur.rowcount
        cur.execute(
            f"DELETE FROM dts_issue WHERE dts_id IN ({placeholders})", ids)
        issue_deleted = cur.rowcount
        return {
            "deleted_issues": issue_deleted,
            "deleted_regression_results": regression_deleted,
            "dts_ids": ids,
        }

    result = _db_query(_do_delete)
    log("DTS_REPO",
        f"delete_dts_issues_by_ids: deleted {result['deleted_issues']} "
        f"issues ({result['deleted_regression_results']} regression rows) "
        f"for eval={evaluation_id or '(n/a)'}")
    return result


def upsert_dts_issues(issues: list[dict], evaluation_id: str,
                      reports_dir: str) -> int:
    """批量写入问题单（UPSERT：按 (evaluation_id, case_id) 去重）。

    重跑时 ON DUPLICATE KEY UPDATE 只更新分析产物字段（root_cause、
    hypotheses、cause_code 等），**不更新**回归字段（status、replay_*）
    和人工标注字段（hypothesis_confirmations）——保留上一轮的回归验证
    结果和人工确认。

    dts_id（PRIMARY KEY）不在 UPDATE 列表中，重跑时旧行的 dts_id 不变，
    dts_regression_result 通过 dts_id 的关联自动存活。

    消失的 case（重跑后不再产生问题单）的旧行 UPSERT 不触发、默认保留；
    其中属于跳过分类（其他非平台工具原因 / 模型幻觉无可修复方）
    的旧行由 ``cleanup_stale_dts_issues``
    在 ``_run_causal_chain`` 内备份后定向清理。
    证据不足等其他「无单」原因的旧行保留（历史语义）。

    Args:
        issues: 问题单 dict 列表，每条含 dts_id、evaluation_id 等。
        evaluation_id: 评测 ID（仅用于日志）。
        reports_dir: 报告目录（保留参数，当前无大字段需写文件）。

    Returns:
        写入的记录条数。
    """
    if not issues:
        return 0

    def _do_insert(cur):
        args = [tuple(iss.get(k) for k in _FIELD_ORDER) for iss in issues]
        cur.executemany(_INSERT_SQL, args)
        return len(args)

    count = _db_query(_do_insert)
    log("DTS_REPO", f"upsert_dts_issues: wrote {count} issues for eval={evaluation_id}")
    return count


def attach_list_confirmation(issues: list[dict]) -> None:
    """列表页「人工确认信息」：读各问题单的分析文件，补标注理由/终审者。

    只读当前页的条数（列表专用，非全量）；文件缺失/字段缺失静默降级为
    空（列表是概览，完整信息含实时回填看详情页）。文件里没有终审者时
    **不实时查漏洞中心**——列表页不做 N 次外部调用，只用冻结数据；
    新数据文件自带终审者，老数据留空显示「-」。
    """
    import os
    import json as _json
    from ...config_loader import get_reports_dir

    reports_dir = get_reports_dir()
    for issue in issues:
        issue["human_confirmation"] = {"summary": "", "operator": ""}
        path = issue.get("analysis_data_path")
        if not path:
            continue
        try:
            with open(os.path.join(reports_dir, path), "r",
                      encoding="utf-8") as f:
                data = _json.load(f)
        except Exception as e:
            log("DTS_REPO", f"列表人工确认信息读取失败"
                            f" dts_id={issue.get('dts_id')}: {e}")
            continue
        if not isinstance(data, dict):
            continue
        issue["human_confirmation"] = {
            "summary": str(data.get("human_confirmation_summary") or ""),
            "operator": str(data.get("human_confirmation_operator") or ""),
        }


def get_dts_issue(dts_id: str) -> dict | None:
    """获取单个问题单详情。

    返回值包含：
    - DTS issue 基本字段（dts_id、case_id、cause_code 等）
    - analysis_data：完整根因分析数据（从 analysis_data_path 指向的文件读取，
      含 session_chain、compressed_summaries、l0_l7_breakpoints、root_cause、
      fix_suggestion 等）
    - session_chains：session 调用链信息。优先取问题单生成时固化的快照
      （session_chains 列）；旧数据没有快照时回退实时查 session_graph。

    Args:
        dts_id: 问题单 ID。

    Returns:
        问题单 dict 或 None（不存在时）。
    """
    def _do_query(cur):
        cur.execute(f"SELECT {_SELECT_COLUMNS} FROM{_FROM_JOIN} WHERE d.dts_id = %s", (dts_id,))
        return cur.fetchone()

    row = _db_query(_do_query)
    if row is None:
        return None
    result = _row_to_dict(row)

    # 项目/任务名称：优先取评测创建时固化的 manifest（任务后续被删除也能显示），
    # 缺失时按 task_id 回退到平台/HIS 汇总表。
    result["project_id"] = ""
    result["project_name"] = ""
    result["task_name"] = ""
    try:
        eid = result.get("evaluation_id") or ""
        tid = result.get("task_id") or ""

        def _names(cur):
            cfg = None
            if eid:
                cur.execute(
                    "SELECT config_json FROM evaluation_snapshot "
                    "WHERE evaluation_id=%s", (eid,))
                r = cur.fetchone()
                if r and r[0]:
                    cfg = json.loads(r[0]) if isinstance(r[0], str) else r[0]
            m = (cfg or {}).get("manifest") or {}
            pid = str(m.get("benchmark_set_id") or "")
            pname = str(m.get("vc_source_project_name")
                        or m.get("vbench_project_name") or "")
            tname = str(m.get("vc_source_task_name") or "")
            if (not pid or not pname or not tname) and tid:
                cur.execute(
                    "SELECT project_id, project_name, task_name "
                    "FROM project_task_summary WHERE task_id=%s LIMIT 1",
                    (tid,))
                r = cur.fetchone()
                if r:
                    pid = pid or str(r[0] or "")
                    pname = pname or str(r[1] or "")
                    tname = tname or str(r[2] or "")
            if (not pid or not pname or not tname) and tid:
                cur.execute(
                    "SELECT project_id, project_name, name "
                    "FROM his_task_summary WHERE task_id=%s LIMIT 1",
                    (tid,))
                r = cur.fetchone()
                if r:
                    pid = pid or str(r[0] or "")
                    pname = pname or str(r[1] or "")
                    tname = tname or str(r[2] or "")
            return pid, pname, tname

        (result["project_id"], result["project_name"],
         result["task_name"]) = _db_query(_names)
    except Exception as e:
        log("DTS_REPO", f"读取项目/任务名称失败 dts_id={dts_id}: {e}")

    # 读取完整根因分析数据文件
    analysis_data_path = result.get("analysis_data_path")
    if analysis_data_path:
        import os
        import json as _json
        from ...config_loader import get_reports_dir
        reports_dir = get_reports_dir()
        file_path = os.path.join(reports_dir, analysis_data_path)
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                result["analysis_data"] = _json.loads(f.read())
        except Exception as e:
            log("DTS_REPO", f"读取完整分析数据失败 dts_id={dts_id} path={analysis_data_path}: {e}")
            result["analysis_data"] = None

    # 历史数据回填终审者：老分析文件没有 human_confirmation_operator/
    # confirmed_at 字段——实时查漏洞中心单 case 接口补上（新数据已有则跳过）。
    # 纯展示回填，不回写冻结的分析文件。
    ad = result.get("analysis_data")
    if isinstance(ad, dict) and not ad.get("human_confirmation_operator"):
        try:
            from ...infrastructure.vuln_center_client import get_case_confirmation
            conf = get_case_confirmation(result.get("case_id") or "")
            if conf:
                ad["human_confirmation_operator"] = conf.get("operator") or ""
                ad["human_confirmation_confirmed_at"] = \
                    conf.get("confirmed_at") or ""
        except Exception as e:
            log("DTS_REPO", f"终审者回填失败 dts_id={dts_id}: {e}")

    # 解析 hypothesis_confirmations JSON（假定线索根因确认状态）
    hc_raw = result.get("hypothesis_confirmations")
    if hc_raw:
        try:
            import json as _json
            hc = _json.loads(hc_raw) if isinstance(hc_raw, str) else hc_raw
            result["hypothesis_confirmations"] = hc if isinstance(hc, dict) else {}
        except Exception:
            result["hypothesis_confirmations"] = {}
    else:
        result["hypothesis_confirmations"] = {}

    # session 调用链：优先用问题单生成时固化的快照；
    # 旧数据没有快照时才实时查 session_graph（重跑/清理期间可能为空）。
    sc_raw = result.get("session_chains")
    snapshot = None
    if sc_raw:
        try:
            snapshot = (json.loads(sc_raw) if isinstance(sc_raw, str) else sc_raw)
        except Exception:
            snapshot = None
    if isinstance(snapshot, dict) and (
            snapshot.get("mining") or snapshot.get("verification")):
        result["session_chains"] = snapshot
    else:
        result["session_chains"] = _query_session_chains(result)

    # 回归验证历史（dts_regression_result，只追加不覆盖）
    result["regression_history"] = list_regression_results(dts_id)

    return result


def build_session_chains_snapshot(evaluation_id: str, analysis_data: dict) -> str:
    """问题单生成时固化 session 调用链（JSON 字符串）。

    页面展示不再依赖 session_graph 的实时状态：重跑、清理或评测仍在
    RESOLVE 之前时，链不会消失。
    """
    chains = _query_session_chains({
        "evaluation_id": evaluation_id,
        "analysis_data": analysis_data or {},
    })
    return json.dumps(chains, ensure_ascii=False)


def get_effective_regression(dts_id: str) -> dict | None:
    """计算问题单的最终回归结论（按提交时间，最近一小时窗口）。

    规则：
    - 窗口内只要有一次 passed（漏洞已消除）→ 结论取 passed；
    - 否则取窗口内提交时间最新的一次；
    - 窗口内没有记录 → 返回 None（调用方保留当前状态）。

    Returns:
        {"status", "replay_result", "replay_data", "replay_eval_id", "message"}
    """
    def _do(cur):
        cur.execute(
            "SELECT status, replay_result, replay_data, task_id, message "
            "FROM dts_regression_result "
            # 只看最终判定：evaluating/error 是中间态，不能写回问题单状态
            "WHERE dts_id = %s AND status IN ('passed','failed') "
            "AND submitted_at >= NOW(3) - INTERVAL 1 HOUR "
            "ORDER BY submitted_at DESC, id DESC",
            (dts_id,),
        )
        return cur.fetchall()

    rows = _db_query(_do)
    if not rows:
        return None

    def _pack(r):
        return {
            "status": r[0] or "",
            "replay_result": r[1] or "",
            "replay_data": r[2] or "",
            "replay_eval_id": r[3] or "",
            "message": r[4] or "",
        }

    for row in rows:
        if row[0] == "passed":
            return _pack(row)
    return _pack(rows[0])


def _query_session_chains(issue: dict) -> dict:
    """从 session_graph 表查询 issue 关联的完整 session 调用链。

    从 analysis_data 中提取 mining + verification 的 session_chain（命中的 session_id），
    然后从 session_graph 表的 parent_map 展开完整调用链：
    - 向上：沿 parent_map 找所有祖先 session
    - 向下：找所有子孙 session（parent 指向当前 session 的）
    最终返回从根到命中 session 的完整调用链。

    Returns:
        {
            "mining": [{"session_id":..., "agent":..., "parent_id":..., "task_type":...}, ...],
            "verification": [...],
            "parent_map": {"session_id": "parent_session_id", ...},
        }
    """
    analysis_data = issue.get("analysis_data") or {}
    evaluation_id = issue.get("evaluation_id", "")
    if not evaluation_id:
        return {"mining": [], "verification": [], "parent_map": {}}

    # 收集命中的 session_id（调用链的种子节点）
    seed_ids: dict[str, set[str]] = {"mining": set(), "verification": set()}
    for chain_type in ("mining", "verification"):
        chain_data = analysis_data.get(chain_type) or {}
        for sid in chain_data.get("session_chain") or []:
            if sid:
                seed_ids[chain_type].add(sid)

    all_seeds = seed_ids["mining"] | seed_ids["verification"]
    if not all_seeds:
        return {"mining": [], "verification": [], "parent_map": {}}

    import json as _json

    def _do_query(cur):
        cur.execute(
            "SELECT task_run_id, graph_json FROM session_graph "
            "WHERE evaluation_id = %s",
            (evaluation_id,),
        )
        return cur.fetchall()

    rows = _db_query(_do_query)

    # 合并所有 graph 的 sessions 和 parent_map
    all_sessions: dict[str, dict] = {}
    all_parent_map: dict[str, str] = {}
    all_children_map: dict[str, list[str]] = {}

    for task_run_id, graph_json in rows:
        graph = _json.loads(graph_json) if isinstance(graph_json, str) else graph_json
        graph_sessions = graph.get("sessions", {}) or {}
        graph_parent_map = graph.get("parent_map", {}) or {}

        for sid, info in graph_sessions.items():
            if sid not in all_sessions:
                info_d = info if isinstance(info, dict) else {}
                all_sessions[sid] = {
                    "session_id": sid,
                    "agent": info_d.get("agent", ""),
                    "session_type": info_d.get("session_type", ""),
                    "task_type": info_d.get("task_type", ""),
                    "task_id": info_d.get("task_id", ""),
                    "status": info_d.get("status", ""),
                    "is_failed_task": info_d.get("is_failed_task", False),
                    "parent_id": graph_parent_map.get(sid, ""),
                    "task_run_id": task_run_id,
                }

        for sid, pid in graph_parent_map.items():
            if sid not in all_parent_map:
                all_parent_map[sid] = pid
            if pid not in all_children_map:
                all_children_map[pid] = []
            if sid not in all_children_map[pid]:
                all_children_map[pid].append(sid)

    # 从种子节点展开祖先链（种子 → 根，不展开子孙）
    def _expand_chain(seeds: set[str]) -> list[str]:
        """从种子 session 出发，向上找祖先，返回祖先链（根→种子顺序）。

        secmate 的 parent_map 是 finding 派生关系（非调用关系），一个 finding
        可派生出大量子 finding，向下展开子孙会把整棵派生树拉进来（如 83 个
        session）。根因分析只需"这个 finding 是怎么被发现的"——从根到种子的
        祖先链，不展开子孙。
        """
        chain_ids: set[str] = set()

        # 向上找祖先
        for sid in seeds:
            cur = sid
            while cur and cur in all_parent_map and cur not in chain_ids:
                chain_ids.add(cur)
                cur = all_parent_map[cur]
            if cur and cur not in chain_ids:
                chain_ids.add(cur)  # 根节点

        # 按从根到叶子排序：找根节点（parent 不在链中的），BFS 往下
        roots = [sid for sid in chain_ids
                 if all_parent_map.get(sid, "") not in chain_ids]
        ordered: list[str] = []
        visited: set[str] = set()
        queue = sorted(roots)
        while queue:
            sid = queue.pop(0)
            if sid in visited:
                continue
            visited.add(sid)
            ordered.append(sid)
            children = [c for c in all_children_map.get(sid, []) if c in chain_ids]
            queue = sorted(children) + queue

        return ordered

    mining_chain_ids = _expand_chain(seed_ids["mining"])
    verify_chain_ids = _expand_chain(seed_ids["verification"])

    # 只返回链中 session 的信息
    def _sessions_for(ids: list[str]) -> list[dict]:
        return [all_sessions[sid] for sid in ids if sid in all_sessions]

    # parent_map 只包含链中的 session
    chain_all = set(mining_chain_ids) | set(verify_chain_ids)
    chain_parent_map = {sid: all_parent_map[sid]
                        for sid in chain_all if sid in all_parent_map}

    return {
        "mining": _sessions_for(mining_chain_ids),
        "verification": _sessions_for(verify_chain_ids),
        "parent_map": chain_parent_map,
    }


def _build_issue_where(
    evaluation_id: str | None = None,
    agent_type: str | None = None,
    status: str | None = None,
    cause_code: str | None = None,
    case_type: str | None = None,
    responsibility: str | None = None,
    label_quality: str | None = None,
    q: str | None = None,
) -> tuple[str, list]:
    """构造问题单查询的 WHERE 子句；列表和统计共用同一套过滤口径。"""
    where_parts: list[str] = []
    params: list = []

    if q:
        # evaluation_name 来自 JOIN evaluation e（非 dts_issue 本表），别名必须是 e
        where_parts.append(
            "(d.dts_id LIKE %s OR d.vuln_title LIKE %s OR d.case_id LIKE %s "
            "OR e.evaluation_name LIKE %s OR d.evaluation_id LIKE %s "
            "OR d.task_id LIKE %s)")
        like = f"%{q}%"
        params.extend([like] * 6)
    if evaluation_id:
        where_parts.append("d.evaluation_id = %s")
        params.append(evaluation_id)
    if agent_type:
        where_parts.append("FIND_IN_SET(%s, d.agent_type) > 0")
        params.append(agent_type)
    if responsibility == "other":
        # 知识库 / 外部数据源 / 评测流程合并为一个责任方
        where_parts.append(
            "(FIND_IN_SET('knowledge', d.responsibility) > 0 "
            "OR FIND_IN_SET('external_data_source', d.responsibility) > 0 "
            "OR FIND_IN_SET('eval_process', d.responsibility) > 0)")
    elif responsibility:
        where_parts.append("FIND_IN_SET(%s, d.responsibility) > 0")
        params.append(responsibility)
    if status == "open":
        # 未关闭 = 尚未回归通过/判定非问题/无法归因/无回归关单/失效
        # （无法归因、无回归关单、失效均视为关闭：退出修复队列）
        where_parts.append(
            "d.status NOT IN "
            "('passed','not_issue','unattributable','no_regression','invalid')")
    elif status:
        where_parts.append("d.status = %s")
        params.append(status)
    if cause_code:
        where_parts.append("d.cause_code = %s")
        params.append(cause_code)
    if case_type:
        where_parts.append("d.case_type = %s")
        params.append(case_type)
    if label_quality in ("precise", "imprecise"):
        # 标注质量：label_quality 列存 JSON（{"precision": ...}），
        # SQL 层 JSON_EXTRACT 过滤（保分页/统计口径一致）；
        # 旧数据 NULL（未知）不匹配任一值
        where_parts.append(
            "JSON_UNQUOTE(JSON_EXTRACT(d.label_quality, '$.precision')) = %s")
        params.append(label_quality)

    where_clause = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
    return where_clause, params


def list_dts_issues(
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
) -> tuple[list[dict], int]:
    """列出问题单（支持过滤 + 分页）。

    Args:
        q: 搜索关键词（模糊匹配 dts_id / vuln_title / case_id /
           evaluation_name / evaluation_id / task_id）。
        label_quality: 标注质量（precise=精确 / imprecise=不精确）。

    Returns:
        (问题单 dict 列表, 匹配总数)
    """
    where_clause, params = _build_issue_where(
        evaluation_id=evaluation_id,
        agent_type=agent_type,
        status=status,
        cause_code=cause_code,
        case_type=case_type,
        responsibility=responsibility,
        label_quality=label_quality,
        q=q,
    )

    def _do_query(cur):
        # 查总数：where_clause 可能引用 e.evaluation_name，必须同样 JOIN evaluation
        cur.execute(
            f"SELECT COUNT(*) FROM{_FROM_JOIN}{where_clause}", tuple(params))
        total = cur.fetchone()[0]
        # 查当前页（精简列，避免拉取大字段）
        sql = (
            f"SELECT {_LIST_COLUMNS} FROM{_FROM_JOIN}{where_clause}"
            f" ORDER BY d.created_at DESC LIMIT %s OFFSET %s"
        )
        cur.execute(sql, tuple(params + [limit, offset]))
        rows = cur.fetchall()
        return rows, total

    rows, total = _db_query(_do_query)
    return [_row_to_list_dict(r) for r in rows], total


# 关闭状态：进入后视为「已关闭」（退出未关闭口径）。
# closed_at 记录关闭时间——x 报「本期关闭了多少」依赖它；
# 历史数据 closed_at 为 NULL 时报表用 updated_at 兜底（近似）。
_CLOSED_STATUSES = ("passed", "no_regression", "unattributable")


def _append_closed_at(set_parts: list[str], update_fields: dict) -> None:
    """状态更新时同步维护 closed_at。

    - 进入关闭状态：首次关闭记 NOW(3)（COALESCE 保证重复更新不覆盖原时间）
    - 回到 open/failed：清空（failed=回归未通过，不算关闭）
    """
    if "status" not in update_fields:
        return
    st = str(update_fields.get("status") or "")
    if st in _CLOSED_STATUSES:
        set_parts.append("closed_at = COALESCE(closed_at, NOW(3))")
    elif st in ("open", "failed"):
        set_parts.append("closed_at = NULL")


def update_dts_issue(dts_id: str, updates: dict) -> bool:
    """更新问题单（root_cause / solution / status 等）。

    Args:
        dts_id: 问题单 ID。
        updates: 待更新字段 dict，支持 root_cause、solution、status、
                 replay_eval_id、replay_result。

    Returns:
        True 表示记录存在且更新成功（含值未变化的幂等 no-op），
        False 表示记录不存在或无更新字段。
    """
    allowed = {
        "root_cause", "solution", "status", "close_reason",
        "replay_eval_id", "replay_result", "replay_data",
        "hypotheses", "label_quality", "hypothesis_confirmations",
        # 冲突裁决：裁决结论 + 按结论联动更新的责任归属
        # （仅 update_issue API 的裁决路径传入，见 dts.py update_issue）
        "adjudication", "cause_code", "responsibility",
    }
    update_fields = {k: v for k, v in updates.items() if k in allowed}
    if not update_fields:
        return False

    set_parts = [f"{k} = %s" for k in update_fields]
    params = list(update_fields.values())
    params.append(dts_id)
    _append_closed_at(set_parts, update_fields)

    sql = f"UPDATE dts_issue SET {', '.join(set_parts)} WHERE dts_id = %s"

    def _do_update(cur):
        cur.execute(sql, tuple(params))
        rowcount = cur.rowcount
        if rowcount > 0:
            return True, rowcount
        # MySQL 的 rowcount 是「实际变更行数」：值本来就等于目标值时返回 0。
        # 必须区分两种情况——记录不存在（失败）vs 幂等 no-op（成功）。
        cur.execute("SELECT 1 FROM dts_issue WHERE dts_id = %s", (dts_id,))
        return cur.fetchone() is not None, rowcount

    exists, rowcount = _db_query(_do_update)
    _detail = "" if rowcount else (" (值未变化)" if exists else " (记录不存在)")
    log("DTS_REPO",
        f"update_dts_issue: dts_id={dts_id}, updated={rowcount}{_detail}")
    return exists


def update_dts_issues_by_case_id(case_id: str, updates: dict) -> list[str]:
    """按 case_id 批量更新全部问题单，返回被更新的 dts_id 列表。

    回归验证是针对漏洞（case_id）的，不是针对单条问题单的。同一个 case_id
    跨多个 evaluation 产生多条问题单，回归结果应同步刷新全部。

    Args:
        case_id: case ID。
        updates: 待更新字段 dict，与 update_dts_issue 相同的 allowed 集合。

    Returns:
        被更新的 dts_id 列表（供写回归历史用）。空列表表示无匹配行。
    """
    allowed = {
        "root_cause", "solution", "status", "close_reason",
        "replay_eval_id", "replay_result", "replay_data",
        "hypotheses", "label_quality", "hypothesis_confirmations",
    }
    update_fields = {k: v for k, v in updates.items() if k in allowed}
    if not update_fields or not case_id:
        return []

    set_parts = [f"{k} = %s" for k in update_fields]
    params = list(update_fields.values())
    _append_closed_at(set_parts, update_fields)

    def _do_update(cur):
        # 先查出全部 dts_id（供写回归历史用）
        cur.execute(
            "SELECT dts_id FROM dts_issue WHERE case_id = %s",
            (case_id,),
        )
        dts_ids = [r[0] for r in cur.fetchall()]
        if not dts_ids:
            return []
        # 批量更新
        sql = (
            f"UPDATE dts_issue SET {', '.join(set_parts)} "
            f"WHERE case_id = %s"
        )
        cur.execute(sql, tuple(params + [case_id]))
        log("DTS_REPO",
            f"update_dts_issues_by_case_id: case_id={case_id}, "
            f"updated={cur.rowcount} rows, dts_ids={dts_ids}")
        return dts_ids

    return _db_query(_do_update)


def insert_regression_result(dts_id: str, task_id: str, case_id: str,
                             match_method: str, is_vulnerable: bool | None,
                             replay_result: str, status: str, message: str,
                             vuln_title: str, replay_data: str) -> bool:
    """记录一次回归验证结果。

    与 ``dts_issue`` 上的 replay_* 字段不同，本表**只追加不覆盖**，
    保留每次回归的全部记录（含提交时间），供详情页展示回归历史。

    Args:
        match_method: 问题单的匹配方式——``dts_id`` / ``case_id`` / ``llm``。
        is_vulnerable: ``True``=漏洞、``False``=非漏洞、``None``=人工审核
            （回归方 verdict 为 MANUAL_REVIEW，未出漏洞/非漏洞结论）。

    Returns:
        新记录的 id；写入异常时返回 None（已记录日志，不抛出）。
    """
    sql = (
        "INSERT INTO dts_regression_result ("
        "  dts_id, task_id, case_id, match_method, is_vulnerable,"
        "  replay_result, status, message, vuln_title, replay_data"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
    )
    params = (
        dts_id, task_id, case_id, (match_method or "")[:16],
        None if is_vulnerable is None else (1 if is_vulnerable else 0),
        replay_result, status, (message or "")[:512], (vuln_title or "")[:512],
        replay_data,
    )

    def _do_insert(cur):
        cur.execute(sql, params)
        return cur.lastrowid if cur.rowcount > 0 else None

    try:
        return _db_query(_do_insert)
    except Exception as e:
        # 历史记录失败不应影响主流程（问题单已更新成功）
        log("DTS_REPO",
            f"insert_regression_result failed dts_id={dts_id}: {e}")
        return None


def update_regression_result(result_id: int, replay_result: str, status: str,
                             message: str, replay_data: str) -> bool:
    """补全一条回归记录（异步判定完成时使用）。

    Returns:
        True 表示更新成功，False 表示记录不存在或写入异常。
    """
    sql = (
        "UPDATE dts_regression_result SET"
        "  replay_result = %s, status = %s, message = %s, replay_data = %s"
        " WHERE id = %s"
    )
    params = (replay_result, status, (message or "")[:512], replay_data, result_id)

    def _do_update(cur):
        cur.execute(sql, params)
        return cur.rowcount > 0

    try:
        return _db_query(_do_update)
    except Exception as e:
        log("DTS_REPO",
            f"update_regression_result failed id={result_id}: {e}")
        return False


def list_regression_results(dts_id: str) -> list[dict]:
    """列出某问题单的全部回归验证记录（按提交时间倒序）。"""
    def _do_query(cur):
        cur.execute(
            "SELECT id, task_id, case_id, match_method, is_vulnerable,"
            " replay_result, status, message, vuln_title, replay_data, submitted_at"
            " FROM dts_regression_result WHERE dts_id = %s"
            " ORDER BY submitted_at DESC, id DESC",
            (dts_id,),
        )
        return cur.fetchall()

    try:
        rows = _db_query(_do_query) or []
    except Exception as e:
        log("DTS_REPO",
            f"list_regression_results failed dts_id={dts_id}: {e}")
        return []

    out = []
    for r in rows:
        submitted = r[10]
        out.append({
            "id": r[0],
            "task_id": r[1],
            "case_id": r[2],
            "match_method": r[3],
            "is_vulnerable": None if r[4] is None else bool(r[4]),
            "replay_result": r[5],
            "status": r[6],
            "message": r[7],
            "vuln_title": r[8],
            "replay_data": r[9],
            "submitted_at": (submitted.isoformat() if hasattr(submitted, "isoformat")
                             else (str(submitted) if submitted else "")),
        })
    return out


def get_dts_stats(
    evaluation_id: str | None = None,
    agent_type: str | None = None,
    status: str | None = None,
    cause_code: str | None = None,
    case_type: str | None = None,
    responsibility: str | None = None,
    label_quality: str | None = None,
    q: str | None = None,
) -> dict:
    """聚合统计问题单（口径与列表过滤一致）。

    Args:
        evaluation_id: 评测 ID 过滤（None 表示全部）。
        其余参数与 list_dts_issues 相同；搜索/筛选变化时统计同步变化。

    Returns:
        {
            "by_status": {"open": N, "passed": N, "failed": N},
            "by_agent_type": {"turing": N, "argo": N, ...},
            "by_cause_code": {"A": N, "B": N, ...},
            "total": N,   # 问题单总数：失效不计入（status=invalid 显式筛选时除外）
        }
    """
    where_clause, params = _build_issue_where(
        evaluation_id=evaluation_id,
        agent_type=agent_type,
        status=status,
        cause_code=cause_code,
        case_type=case_type,
        responsibility=responsibility,
        label_quality=label_quality,
        q=q,
    )
    params = tuple(params)

    def _do_query(cur):
        # 按 status 分组
        cur.execute(
            f"SELECT d.status, COUNT(*) FROM{_FROM_JOIN}{where_clause}"
            f" GROUP BY d.status",
            params,
        )
        by_status = {row[0]: row[1] for row in cur.fetchall()}

        # 按 agent_type 分组
        cur.execute(
            f"SELECT d.agent_type, COUNT(*) FROM{_FROM_JOIN}{where_clause}"
            f" GROUP BY d.agent_type",
            params,
        )
        by_agent = {row[0]: row[1] for row in cur.fetchall()}

        # 按 cause_code 分组
        cur.execute(
            f"SELECT d.cause_code, COUNT(*) FROM{_FROM_JOIN}{where_clause}"
            f" GROUP BY d.cause_code",
            params,
        )
        by_cause = {row[0]: row[1] for row in cur.fetchall()}

        # 按 case_type（FP/FN）分组——口径与 total 一致：失效（invalid）
        # 不占问题数量；否则「误报问题单数」会大于「问题单总数」
        # （子集大于全集）。显式按状态筛选时按筛选口径统计。
        if (status or "").strip():
            ct_where = where_clause
        else:
            ct_where = (where_clause + " AND " if where_clause
                        else " WHERE ") + "d.status != 'invalid'"
        cur.execute(
            f"SELECT d.case_type, COUNT(*) FROM{_FROM_JOIN}{ct_where}"
            f" GROUP BY d.case_type",
            params,
        )
        by_case_type = {row[0]: row[1] for row in cur.fetchall()}

        # 按 responsibility 分组（逗号分隔多值，每条取第一个）
        # where_clause 为空（无 evaluation_id）时用 WHERE，非空时用 AND
        resp_where = (where_clause + " AND " if where_clause
                      else " WHERE ")
        cur.execute(
            f"SELECT d.responsibility, COUNT(*) FROM{_FROM_JOIN}"
            f"{resp_where}d.responsibility IS NOT NULL AND d.responsibility != ''"
            f" GROUP BY d.responsibility",
            params,
        )
        by_resp_raw = {row[0]: row[1] for row in cur.fetchall()}
        by_responsibility: dict[str, int] = {}
        for resp_str, cnt in by_resp_raw.items():
            for r in str(resp_str).split(","):
                r = r.strip()
                if r:
                    by_responsibility[r] = by_responsibility.get(r, 0) + cnt

        # 根因确认统计（从 hypothesis_confirmations JSON 聚合）
        hc_where = (where_clause + " AND " if where_clause
                    else " WHERE ")
        cur.execute(
            f"SELECT d.hypothesis_confirmations FROM{_FROM_JOIN}"
            f"{hc_where}d.hypothesis_confirmations IS NOT NULL"
            f" AND d.hypothesis_confirmations != ''",
            params,
        )
        confirm_rows = cur.fetchall()
        confirmed_root = 0
        confirmed_not_root = 0
        confirmed_by_cause: dict[str, int] = {}
        confirmed_by_agent: dict[str, int] = {}
        for (hc_raw,) in confirm_rows:
            try:
                hc = json.loads(hc_raw) if isinstance(hc_raw, str) else hc_raw
            except Exception:
                continue
            if not isinstance(hc, dict):
                continue
            for key, val in hc.items():
                if not isinstance(val, dict):
                    continue
                is_root = val.get("is_root")
                if is_root is None:
                    continue
                cause = val.get("cause_code", "")
                agent = val.get("agent_type", "")
                if is_root is True:
                    confirmed_root += 1
                    if cause:
                        confirmed_by_cause[cause] = confirmed_by_cause.get(cause, 0) + 1
                    if agent:
                        confirmed_by_agent[agent] = confirmed_by_agent.get(agent, 0) + 1
                elif is_root is False:
                    confirmed_not_root += 1

        # 总数：失效不占问题数量（用户定稿）——不计入总量；
        # 显式按状态筛选时按筛选口径统计（如 status=invalid 仍返回失效单数）
        if (status or "").strip():
            total = sum(int(n or 0) for n in by_status.values())
        else:
            total = sum(int(n or 0) for st_, n in by_status.items()
                        if st_ != "invalid")

        return {
            "by_status": by_status,
            "by_agent_type": by_agent,
            "by_cause_code": by_cause,
            "by_case_type": by_case_type,
            "by_responsibility": by_responsibility,
            "root_confirmation": {
                "confirmed_root": confirmed_root,
                "confirmed_not_root": confirmed_not_root,
                "by_cause_code": confirmed_by_cause,
                "by_agent_type": confirmed_by_agent,
            },
            "total": total,
        }

    return _db_query(_do_query)


def list_dts_by_case(case_id: str) -> list[dict]:
    """列出某个 case 的全部问题单。

    Args:
        case_id: case ID。

    Returns:
        问题单 dict 列表。
    """
    sql = (
        f"SELECT {_SELECT_COLUMNS} FROM{_FROM_JOIN}"
        f" WHERE d.case_id = %s ORDER BY d.created_at ASC"
    )

    def _do_query(cur):
        cur.execute(sql, (case_id,))
        return cur.fetchall()

    rows = _db_query(_do_query)
    return [_row_to_dict(r) for r in rows]


def list_dts_by_task(task_id: str) -> list[dict]:
    """列出某个原始数据任务的全部问题单。

    同一个 case+cause_code+breakpoint_level 可能因多次评测产生多条记录，
    只返回最新评测的记录（按 created_at 降序去重）。

    Args:
        task_id: 原始数据任务 ID（manifest 中的 task_id）。

    Returns:
        问题单 dict 列表。
    """
    sql = (
        f"SELECT {_SELECT_COLUMNS} FROM{_FROM_JOIN}"
        f" WHERE d.task_id = %s"
        f" ORDER BY d.created_at DESC"
    )

    def _do_query(cur):
        cur.execute(sql, (task_id,))
        return cur.fetchall()

    rows = _db_query(_do_query)
    seen: set[tuple[str, str, str]] = set()
    result: list[dict] = []
    for r in rows:
        d = _row_to_dict(r)
        key = (d.get("case_id", ""), d.get("cause_code", ""),
               d.get("breakpoint_level", ""))
        if key in seen:
            continue
        seen.add(key)
        result.append(d)
    return result


def get_post_regression_fpr(evaluation_id: str) -> dict:
    """计算回归后误报率/漏报率（按 case_type 分组）。

    回归验证后，passed 表示问题已消除，failed 表示问题未消除。
    open 状态的问题单未参与回归验证，不计入分母。

    按 case_type 拆分口径：
    - FP（误报单）failed/(passed+failed) → post_regression_fpr（回归后误报率）
    - FN（漏报单）failed/(passed+failed) → post_regression_fnr（回归后漏报率）

    Args:
        evaluation_id: 评测 ID。

    Returns:
        {
            "post_regression_fpr": float | None,  # FP 单回归后误报率，无数据时 None
            "post_regression_fnr": float | None,  # FN 单回归后漏报率，无数据时 None
            "passed_count": int,   # 全部问题单 passed
            "failed_count": int,   # 全部问题单 failed
            "verified_total": int, # passed + failed
            "open_count": int,     # 未参与回归验证
            "total": int,          # 全部问题单
            "by_case_type": {
                "FP": {"passed": int, "failed": int, "verified_total": int},
                "FN": {"passed": int, "failed": int, "verified_total": int},
            },
        }
    """
    where_clause = " WHERE d.evaluation_id = %s"
    params = (evaluation_id,)

    def _do_query(cur):
        # 按 (case_type, status) 分组统计
        cur.execute(
            f"SELECT d.case_type, d.status, COUNT(*) FROM{_FROM_JOIN}{where_clause}"
            f" GROUP BY d.case_type, d.status",
            params,
        )
        return cur.fetchall()

    rows = _db_query(_do_query)
    # by_case_type[case_type][status] = count
    by_case_type: dict[str, dict[str, int]] = {"FP": {}, "FN": {}}
    if rows:
        for case_type, status, cnt in rows:
            bucket = by_case_type.setdefault(case_type or "", {})
            bucket[status] = bucket.get(status, 0) + cnt

    def _rate(case_type: str) -> float | None:
        bucket = by_case_type.get(case_type, {})
        passed = bucket.get("passed", 0)
        failed = bucket.get("failed", 0)
        verified = passed + failed
        if verified <= 0:
            return None
        return round(failed / verified, 4)

    fp_rate = _rate("FP")
    fn_rate = _rate("FN")

    fp_passed = by_case_type.get("FP", {}).get("passed", 0)
    fp_failed = by_case_type.get("FP", {}).get("failed", 0)
    fn_passed = by_case_type.get("FN", {}).get("passed", 0)
    fn_failed = by_case_type.get("FN", {}).get("failed", 0)

    passed_count = fp_passed + fn_passed
    failed_count = fp_failed + fn_failed
    verified_total = passed_count + failed_count
    total = sum(
        sum(bucket.values()) for bucket in by_case_type.values()
    )

    return {
        "post_regression_fpr": fp_rate,
        "post_regression_fnr": fn_rate,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "verified_total": verified_total,
        "open_count": total - verified_total,
        "total": total,
        "by_case_type": {
            "FP": {
                "passed": fp_passed,
                "failed": fp_failed,
                "verified_total": fp_passed + fp_failed,
            },
            "FN": {
                "passed": fn_passed,
                "failed": fn_failed,
                "verified_total": fn_passed + fn_failed,
            },
        },
    }
