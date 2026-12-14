"""Case 匹配器 — 用 LLM 将原始数据 case 与基线 case 做语义匹配。

开发态下原始数据和基线是不同项目的数据，case_id 不相同，
需要用 LLM 判断哪些 case 描述的是同一个漏洞。

匹配策略：
1. 用本地 tokenizer 精确计算 token 数
2. 按 token 上限动态分批，每批放尽可能多的基线 case
3. 每条原始数据 case 对每批基线 case 做一次 LLM 调用
4. LLM 返回匹配结果（same_vuln + confidence + reason）
"""
from __future__ import annotations

from ..infra import llm as llm_mod
from ..infra.token_counter import count_tokens, fit_batch_by_token
from ..infra.log_util import log

# 模型最大上下文 token 数 — 优先用 LLM 运行时收集的值，否则默认 128K
_DEFAULT_MAX_CONTEXT = 1_048_576
# 预留给 system prompt + 输出 + 格式的 token 数
_RESERVE_TOKENS = 8192

_PROMPT_SYSTEM = """你是漏洞匹配判定器。给你一条待判定的漏洞和一批参考漏洞，请判断待判定漏洞和哪些参考漏洞是同一个漏洞。

每个漏洞会以如下文本格式给出：
- 标题: ...
- 类型: ...（可能缺失）
- 源文件: ...（可能缺失）
- 描述: ...（可能很长）

判断标准：优先使用漏洞五要素（位置/入口/根因/触发/后果）比较，判断两边是不是**同一个漏洞**（不是同一类漏洞）。

**关键定义**：同一个漏洞 = 同一个漏洞点 + 同一个根因。
不同漏洞链的同类漏洞、同模式但不同 sink 的漏洞都不是同一个漏洞。

具体来说：
1. 位置（sink）：漏洞最终触发位置（函数 + 文件:行）。
   **这是最关键的判据之一**——两边必须指向同一个漏洞点。
   同一漏洞可能在不同层级被描述（一边写 HTTP 入口控制器、一边写底层 sink），
   只要落在同一条链的同一个 sink 上即可。
2. 根因：可控输入 经 缺失/错误的校验 驱动 危险操作。
   **另一个最关键的判据**。根因一致 + 位置一致 → 同一个漏洞。
   同一 sink、不同外部入口 → 仍然是同一个漏洞（一个漏洞多个攻击向量）。
   同一模式但不同 sink（不同函数/文件）→ 不是同一个漏洞。
3. 入口/触发/后果：辅助确认，不要求逐字一致。
4. 漏洞类型 / CWE：只作辅助参考。两边分类不同不代表不是同一个漏洞
   （分类视角可能在「缺失校验」和「内存安全后果」之间漂移），
   禁止用 CWE 是否相等直接下结论。
5. 只有描述相似、但位置或根因对不上 → 不是同一个漏洞。
6. 若某一侧的位置或根因是「未确认」（材料本身缺失），**不得仅因此判为不同漏洞**；
   应结合另一侧、入口/触发/后果和原始描述继续判断。

注意：两边的标题和描述可能写法不同，但说的可能是同一个漏洞。请仔细阅读全部内容综合判断。
**不同漏洞链的同类漏洞一定不是同一个漏洞**；但同一条链上不同层级的描述应视为同一漏洞。

对每个参考漏洞，返回判断结果。index 是参考漏洞在列表中的序号（从0开始）；confidence 填判定置信度（0-1）。

下面的 schema 是字段示意，不是可直接复制的 JSON；每个字段只取一个值，必须是合法 JSON。

只返回 JSON：
{
  "matches": [
    {"index": 0, "same_vuln": true, "confidence": 0.9, "reason": "简要说明"},
    {"index": 1, "same_vuln": false, "confidence": 0.8, "reason": "简要说明"}
  ]
}
"""


def _case_to_text(c: dict) -> str:
    """将 case 转为 LLM 可读的文本；有五要素卡片时优先用卡片。"""
    title = c.get("title") or c.get("vuln_title") or ""
    parts = [f"标题: {title}"]
    card = c.get("vuln_card") or {}
    if card:
        parts.append("五要素:")
        for label, key in (("位置", "location"), ("入口", "entry"),
                           ("根因", "root_cause"), ("触发", "trigger"),
                           ("后果", "impact")):
            parts.append(f"  {label}：{card.get(key) or '未确认'}")
        return "\n".join(parts)
    desc = c.get("description") or ""
    vt = c.get("vuln_type") or ""
    sf = c.get("source_file") or ""
    if vt:
        parts.append(f"类型: {vt}")
    if sf:
        parts.append(f"源文件: {sf}")
    parts.append(f"描述: {desc}")
    return "\n".join(parts)


def match_cases(
    raw_cases: list[dict],
    baseline_cases: list[dict],
    evaluation_id: str,
    cancel_cb=None,
    progress_cb=None,
) -> list[dict]:
    """将原始数据 case 与基线 case 做 LLM 语义匹配。

    Args:
        raw_cases: 原始数据 case 列表（引擎上报）
        baseline_cases: 基线 case 列表（标准答案）
        evaluation_id: 评测 ID
        cancel_cb: 取消回调
        progress_cb: 进度回调，签名 progress_cb(done: int, total: int, matched: int)

    Returns:
        匹配结果列表，每条：
        {
            "raw_case_id": "...",
            "raw_title": "...",
            "matched_baseline_case_id": "..." or None,
            "matched_baseline_index": int or None,
            "confidence": float,
            "reason": "...",
        }
    """
    if not raw_cases or not baseline_cases:
        return []

    # 获取模型最大上下文 token 数（优先用运行时收集的值）
    max_ctx = llm_mod.get_max_context_tokens() or _DEFAULT_MAX_CONTEXT

    # 基线 case 文本
    baseline_texts = [_case_to_text(c) for c in baseline_cases]

    # 动态分批：按 token 上限决定每批放多少条基线 case
    batches = fit_batch_by_token(
        baseline_texts,
        max_tokens=max_ctx,
        reserve_tokens=_RESERVE_TOKENS,
    )

    log("MATCH", f"基线 {len(baseline_cases)} 条分 {len(batches)} 批 "
          f"(每批 {len(batches[0]) if batches else 0}~"
          f"{max(len(b) for b in batches) if batches else 0} 条) "
          f"原始数据 {len(raw_cases)} 条 → "
          f"预计 {len(raw_cases) * len(batches)} 次 LLM 调用",
        eval_id=evaluation_id)

    # 对每条原始数据 case，对每批基线做 LLM 匹配
    # 用 LLM gate 控制并发
    def _do_match(args: tuple) -> dict:
        """单次 LLM 调用：1 条原始数据 × 1 批基线。

        返回 raw_idx 和本批所有 same_vuln=true 的候选匹配（按 confidence 降序）。
        不只返回 best_match — 保留全部候选，供去重阶段回填次优匹配。
        """
        raw_idx, batch_idx = args
        raw_case = raw_cases[raw_idx]
        batch_indices = batches[batch_idx]
        raw_text = _case_to_text(raw_case)

        # 构造基线列表（只含本批的 case）
        baseline_items = []
        for bi in batch_indices:
            baseline_items.append(f"[{len(baseline_items)}] {baseline_texts[bi]}")

        user_content = (
            f"待判定漏洞:\n{raw_text}\n\n"
            f"参考漏洞列表:\n" + "\n---\n".join(baseline_items) + "\n\n"
            f"对每个参考漏洞判断是否同一个漏洞。"
        )

        messages = [
            {"role": "system", "content": _PROMPT_SYSTEM},
            {"role": "user", "content": user_content},
        ]

        raw_case_id = raw_case.get("case_id") or raw_case.get("id") or ""
        raw_title = raw_case.get("title") or raw_case.get("vuln_title") or ""

        try:
            result = llm_mod.chat_json(
                messages, temperature=0, reasoning_effort="none",
                required_keys=["matches"])
            matches = result.get("matches", [])

            # 收集本批所有 same_vuln=true 的候选（按 confidence 降序）
            candidates = []
            for m in matches:
                if m.get("same_vuln"):
                    conf = float(m.get("confidence", 0))
                    local_idx = int(m.get("index", -1))
                    if 0 <= local_idx < len(batch_indices):
                        candidates.append({
                            "matched_baseline_case_id": baseline_cases[
                                batch_indices[local_idx]
                            ].get("case_id")
                                or baseline_cases[
                                    batch_indices[local_idx]
                                ].get("id") or "",
                            "matched_baseline_title": baseline_cases[
                                batch_indices[local_idx]
                            ].get("title")
                                or baseline_cases[
                                    batch_indices[local_idx]
                                ].get("vuln_title") or "",
                            "matched_baseline_index": batch_indices[local_idx],
                            "confidence": conf,
                            "reason": m.get("reason", ""),
                            "matched_baseline_card": baseline_cases[
                                batch_indices[local_idx]
                            ].get("vuln_card") or {},
                        })
            candidates.sort(key=lambda x: x["confidence"], reverse=True)
            return {
                "raw_idx": raw_idx,
                "raw_case_id": raw_case_id,
                "raw_title": raw_title,
                "raw_card": raw_case.get("vuln_card") or {},
                "candidates": candidates,
                "batch": batch_idx,
            }
        except Exception as e:
            log("MATCH", f"LLM 匹配失败 raw={raw_case_id} "
                  f"batch={batch_idx}: {e}",
                eval_id=evaluation_id)
            return {
                "raw_idx": raw_idx,
                "raw_case_id": raw_case_id,
                "raw_title": raw_title,
                "candidates": [],
                "batch": batch_idx,
                "error": str(e),
            }

    # 生成所有 (raw_idx, batch_idx) 组合
    tasks = [
        (ri, bi)
        for ri in range(len(raw_cases))
        for bi in range(len(batches))
    ]

    # 用 LLM gate 并发提交
    futures = llm_mod.submit_llm_batch(_do_match, tasks, cancel_cb=cancel_cb)

    # 收集结果：每条原始数据 case 汇总所有批次的候选匹配
    # candidates_by_raw[raw_idx] = [candidate, ...]（跨批次合并，按 confidence 降序）
    candidates_by_raw: dict[int, list[dict]] = {}
    raw_meta: dict[int, dict] = {}  # raw_idx → {raw_case_id, raw_title}
    done_count = 0
    total_count = len(futures)
    for fut in futures:
        try:
            result = fut.result()
            done_count += 1
            if result is None:
                continue
            raw_idx = result.get("raw_idx")
            if raw_idx is None:
                # 兼容：从 raw_case_id 反查
                raw_case_id = result.get("raw_case_id", "")
                for ri, rc in enumerate(raw_cases):
                    if (rc.get("case_id") or rc.get("id") or "") == raw_case_id:
                        raw_idx = ri
                        break
            if raw_idx is None:
                continue

            raw_meta.setdefault(raw_idx, {
                "raw_case_id": result.get("raw_case_id", ""),
                "raw_title": result.get("raw_title", ""),
            })
            candidates_by_raw.setdefault(raw_idx, []).extend(
                result.get("candidates", [])
            )

            if progress_cb and done_count % 10 == 0:
                matched_count = sum(
                    1 for ri, cands in candidates_by_raw.items() if cands
                )
                progress_cb(done_count, total_count, matched_count)
        except Exception as e:
            log("MATCH", f"收集匹配结果失败: {e}",
                eval_id=evaluation_id)

    # 每条原始数据的候选按 confidence 降序排序
    for ri in candidates_by_raw:
        candidates_by_raw[ri].sort(key=lambda x: x["confidence"], reverse=True)

    if progress_cb:
        matched_count = sum(1 for cands in candidates_by_raw.values() if cands)
        progress_cb(done_count, total_count, matched_count)

    # ── 去重 + 回填 ──
    # 一个基线 case 只能被一条原始 case 匹配。
    # 多条原始 case 匹配到同一个基线时，只保留 confidence 最高的；
    # 被踢掉的原始 case 从自己的候选列表里取下一个未被占用的基线（回填）。
    #
    # 算法：按每条原始数据的最高候选 confidence 降序处理，
    #       高 confidence 的原始数据先占用基线，
    #       低 confidence 的原始数据如果撞了就回填到自己的次优候选。
    occupied_baselines: set[str] = set()
    # 处理顺序：有候选的按最高 confidence 降序，无候选的排最后
    raw_order = sorted(
        range(len(raw_cases)),
        key=lambda ri: (
            -(candidates_by_raw.get(ri, [{}])[0].get("confidence", 0)
              if candidates_by_raw.get(ri) else 0),
        ),
    )

    # 按 raw_idx → result 映射，最后按原始顺序输出
    result_by_raw: dict[int, dict] = {}

    for ri in raw_order:
        meta = raw_meta.get(ri, {})
        rc = raw_cases[ri]
        raw_case_id = meta.get("raw_case_id") or rc.get("case_id") or rc.get("id") or ""
        raw_title = meta.get("raw_title") or rc.get("title") or rc.get("vuln_title") or ""

        cands = candidates_by_raw.get(ri, [])
        chosen = None
        reason = "无匹配"
        for cand in cands:
            bid = cand.get("matched_baseline_case_id", "")
            if not bid:
                continue
            if bid in occupied_baselines:
                continue  # 该基线已被占用，尝试下一个候选
            chosen = cand
            occupied_baselines.add(bid)
            reason = cand.get("reason", "")
            break

        if chosen:
            result_by_raw[ri] = {
                "raw_case_id": raw_case_id,
                "raw_title": raw_title,
                "matched_baseline_case_id": chosen.get("matched_baseline_case_id"),
                "matched_baseline_title": chosen.get("matched_baseline_title"),
                "matched_baseline_index": chosen.get("matched_baseline_index"),
                "confidence": chosen.get("confidence", 0.0),
                "reason": reason,
            }
        else:
            # 所有候选都被占用或无候选
            skipped = [c.get("matched_baseline_case_id", "") for c in cands
                       if c.get("matched_baseline_case_id")]
            if skipped:
                reason = f"候选基线 {','.join(skipped[:3])} 均已被占用"
            result_by_raw[ri] = {
                "raw_case_id": raw_case_id,
                "raw_title": raw_title,
                "matched_baseline_case_id": None,
                "matched_baseline_title": None,
                "matched_baseline_index": None,
                "confidence": 0.0,
                "reason": reason,
            }

    # 按原始数据顺序输出
    results = [result_by_raw[ri] for ri in range(len(raw_cases))]

    # 去重统计：回填了多少条
    backfilled = 0
    for ri, cands in candidates_by_raw.items():
        if not cands:
            continue
        # 如果最终匹配的不是第一个候选，说明发生了回填
        r = result_by_raw.get(ri, {})
        if r.get("matched_baseline_case_id") and r["matched_baseline_case_id"] != cands[0].get("matched_baseline_case_id"):
            backfilled += 1

    if backfilled > 0:
        log("MATCH", f"去重回填: {backfilled} 条原始数据使用了次优候选",
            eval_id=evaluation_id)

    matched = sum(1 for r in results if r.get("matched_baseline_case_id"))
    log("MATCH", f"匹配完成: {matched}/{len(results)} 条原始数据找到匹配",
        eval_id=evaluation_id)

    return results
