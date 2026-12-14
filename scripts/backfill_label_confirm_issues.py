"""补建历史「标注前提待确认 + 顶层根因知识缺失（C）」漏掉的问题单。

背景：旧规则对这类 case 直接跳过建单；现在改为照常生成「补充知识」单。
本脚本扫描冻结的 ``{eid}_lifecycle.json``，找出旧原因
「标注前提待确认，未生成问题单」的 case，复用
``{eid}_debug_root_cause.json`` 重跑因果链 + 问题单生成（不重跑 LLM）。

用法（在 eval-engine 运行环境内执行）::

    # 1) 先看会补哪些，不写库
    python scripts/backfill_label_confirm_issues.py

    # 2) 确认后写库
    python scripts/backfill_label_confirm_issues.py --apply

    # 3) 只处理指定评测
    python scripts/backfill_label_confirm_issues.py --evaluation-id EV-xxx --apply

    # 4) 同时从冻结 lifecycle 的 skipped_cases 中移除已补建的 case
    python scripts/backfill_label_confirm_issues.py --apply --update-lifecycle
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

_OLD_REASON = "标注前提待确认，未生成问题单"


def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _affected_cases(lifecycle: dict) -> list[dict]:
    return [
        c for c in (lifecycle.get("skipped_cases") or [])
        if str(c.get("reason") or "").strip() == _OLD_REASON
    ]


def _write_json_atomic(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true",
                    help="实际写库；缺省只打印待补建清单")
    ap.add_argument("--update-lifecycle", action="store_true",
                    help="从冻结 lifecycle 的 skipped_cases 移除已补建 case")
    ap.add_argument("--evaluation-id", action="append", default=[],
                    help="只处理指定评测，可重复")
    ap.add_argument("--reports-dir", default="",
                    help="报告目录；默认取 EVAL_REPORTS_DIR")
    args = ap.parse_args()

    from athena_eval_engine.config_loader import get_reports_dir
    reports_dir = args.reports_dir or get_reports_dir()

    targets: list[tuple[str, list[dict], str]] = []
    if args.evaluation_id:
        eids = [e.strip() for e in args.evaluation_id if e.strip()]
        for eid in eids:
            path = os.path.join(reports_dir, f"{eid}_lifecycle.json")
            if not os.path.isfile(path):
                print(f"[SKIP] {eid}: lifecycle 不存在")
                continue
            cases = _affected_cases(_load_json(path))
            if cases:
                targets.append((eid, cases, path))
            else:
                print(f"[SKIP] {eid}: 无旧规则跳过的 case")
    else:
        for path in sorted(glob.glob(
                os.path.join(reports_dir, "*_lifecycle.json"))):
            eid = os.path.basename(path)[:-len("_lifecycle.json")]
            try:
                cases = _affected_cases(_load_json(path))
            except Exception as e:
                print(f"[WARN] 读取失败 {path}: {e}")
                continue
            if cases:
                targets.append((eid, cases, path))

    if not targets:
        print("没有需要补建的评测。")
        return 0

    total_cases = sum(len(c) for _, c, _ in targets)
    print(f"命中 {len(targets)} 个评测，共 {total_cases} 个 case：")
    for eid, cases, _ in targets:
        print(f"  {eid}: {len(cases)} 个")
        for c in cases:
            print(f"    - {c.get('case_id')} {c.get('vuln_title') or ''}")

    if not args.apply:
        print("\n当前为 dry-run；确认后加 --apply 写库。")
        return 0

    from athena_eval_engine.v2.persistence.dts_repo import (
        list_dts_issues)
    from athena_eval_engine.v2.pipeline.orchestrator import Orchestrator

    ok = 0
    failed = 0
    for eid, cases, life_path in targets:
        debug_path = os.path.join(
            reports_dir, f"{eid}_debug_root_cause.json")
        if not os.path.isfile(debug_path):
            print(f"[SKIP] {eid}: 缺少 {debug_path}")
            failed += 1
            continue
        try:
            results = _load_json(debug_path).get("results") or []
        except Exception as e:
            print(f"[FAIL] {eid}: 读取根因数据失败: {e}")
            failed += 1
            continue
        if not results:
            print(f"[SKIP] {eid}: 根因结果为空")
            failed += 1
            continue

        existing, _ = list_dts_issues(evaluation_id=eid, limit=1)
        task_id = (existing[0].get("task_id", "")
                   if existing else "") or ""
        try:
            cc = Orchestrator()._run_causal_chain(
                results, evaluation_id=eid,
                reports_dir=reports_dir, task_id=task_id)
        except Exception as e:
            print(f"[FAIL] {eid}: 重生成失败: {e}")
            failed += 1
            continue

        generated = {str(c) for c in cc.get("dts_case_ids", []) if c}
        wanted = [str(c.get("case_id")) for c in cases]
        created = [cid for cid in wanted if cid in generated]
        print(f"[OK] {eid}: 生成 {len(generated)} 条单，"
              f"其中目标 case {len(created)}/{len(wanted)}")
        ok += 1

        if args.update_lifecycle and created:
            try:
                life = _load_json(life_path)
                created_set = set(created)
                life["skipped_cases"] = [
                    c for c in (life.get("skipped_cases") or [])
                    if str(c.get("case_id")) not in created_set
                ]
                _write_json_atomic(life_path, life)
                print(f"       已从 lifecycle 移除 {len(created)} 条 skipped")
            except Exception as e:
                print(f"[WARN] {eid}: 更新 lifecycle 失败: {e}")

    print(f"\n完成：成功 {ok}，失败 {failed}，共 {len(targets)} 个评测。")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
