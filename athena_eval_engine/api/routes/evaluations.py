"""FastAPI app + 路由。

POST /api/v1/evaluations              → 创建 + 后台异步跑（最多 N 并发，超出排队）
GET  /api/v1/evaluations              → 列表（web.py）
GET  /api/v1/evaluations/{id}         → 状态
DELETE /api/v1/evaluations/{id}       → 删除
POST /api/v1/evaluations/{id}/retry   → 重试
POST /api/v1/evaluations/{id}/cancel  → 取消
GET  /api/v1/evaluations/running      → 运行中列表

v2 报告端点在 v2/api/routes.py（/api/v2/evaluations/{id}/report 等）。
"""
from __future__ import annotations
import asyncio
import calendar
import os
import re
import sys
import threading
from datetime import datetime, timedelta
from collections import deque
from concurrent.futures import ThreadPoolExecutor, Future
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from ...application import evaluation_service as es
from ...infrastructure.log_util import log, set_eval_ctx, clear_eval_ctx, log_error
from ...infrastructure.concurrency import get as _conc_get, set_val as _conc_set
from ...v2.pipeline.state_machine import RUNNING_STATES

# 调大 GIL 切换间隔：600 线程下减少切换开销，让 HTTP 处理器能及时拿到 GIL
sys.setswitchinterval(0.015)
from .web import router as web_router
from .platform import router as platform_router
from .benchmark_system import vb as vbench_router, sys_r as sys_router

# 报告目录（统一从 config_loader 读取）
from ...config_loader import get_reports_dir, DATA_ROOT
REPORTS_DIR = get_reports_dir()

# 最多 N 个评测同时运行，其余排队等待
# 线程池固定大小（上界由 eval_pool_max 控制），通过队列 + 协作取消动态控制实际并发数
#   - 增大并发：_try_dispatch() 从队列调度（暂停的优先于新任务）
#   - 减小并发：_pause_excess() 对最晚创建的任务设 cancel_requested，
#     任务在下一个 _check_cancel 阶段边界退出，状态设为 QUEUED
_executor = ThreadPoolExecutor(max_workers=_conc_get("eval_pool_max"), thread_name_prefix="eval")
_running_futures: dict[str, Future] = {}  # 已提交到池（运行中 + 暂停中）
_pausing_eids: set[str] = set()  # 已发取消信号但尚未退出的任务
_paused_evals: deque[str] = deque()  # 暂停的任务（优先级高于新任务）
_pending_evals: deque[tuple[str, object]] = deque()  # 新任务等待队列
_running_lock = threading.Lock()
_TERMINAL_EVALUATION_STATUSES = {"COMPLETED", "COMPLETED_WITH_WARNINGS", "FAILED", "CANCELLED"}


def get_max_concurrent_evals() -> int:
    return _conc_get("max_concurrent_evals")


def _running_count() -> int:
    """实际运行中（已提交但未在暂停中）。须在 _running_lock 内调用。"""
    return len(_running_futures) - len(_pausing_eids)


def set_max_concurrent_evals(n: int):
    """设置最大并发评测数。立即生效，无需重建线程池。

    增大时从队列调度等待任务（暂停的优先于新任务），并清除暂停中的取消标记；
    减小时暂停最晚创建的任务（协作取消，在下一个阶段边界退出）。
    """
    old = _conc_get("max_concurrent_evals")
    _conc_set("max_concurrent_evals", n)
    n = _conc_get("max_concurrent_evals")  # 范围限制后的值
    if n > old:
        # 增大：清除暂停中任务的取消标记（让它们继续运行）
        with _running_lock:
            to_clear = list(_pausing_eids)
            _pausing_eids.clear()
        for eid in to_clear:
            es.clear_cancel(eid)
            log("THREAD", f"{eid} 暂停取消（并发数增大）")
        _try_dispatch()  # 调度等待中的任务
    elif n < old:
        _pause_excess(n)  # 减小：暂停多余的任务
    log("THREAD", f"max_concurrent_evals: {old} → {n}")


def _try_dispatch():
    """从队列调度任务到线程池。暂停的任务优先于新任务。"""
    while True:
        with _running_lock:
            if _running_count() >= _conc_get("max_concurrent_evals"):
                return
            if _paused_evals:
                eid = _paused_evals.popleft()
                es.clear_cancel(eid)  # 清除取消标记
                fn = lambda e=eid: _run_bg_resume(e)
            elif _pending_evals:
                eid, fn = _pending_evals.popleft()
            else:
                return
            fut = _executor.submit(fn)
            _running_futures[eid] = fut
            log("THREAD", f"_try_dispatch: 调度 {eid} (running={len(_running_futures)}, pausing={len(_pausing_eids)}, "
                  f"pending={len(_pending_evals)}, paused={len(_paused_evals)})")
        # done callback 在锁外注册
        def _done_cb(f, eid=eid):
            with _running_lock:
                cur = _running_futures.get(eid)
                if cur is not None and cur is f:
                    _running_futures.pop(eid, None)
                else:
                    log("THREAD", f"_done_cb: {eid} cur is f={cur is f} (cur={'set' if cur else 'None'}, "
                          f"running={len(_running_futures)}, pausing={len(_pausing_eids)})")
                was_pausing = eid in _pausing_eids
                _pausing_eids.discard(eid)
                if was_pausing:
                    # 任务被暂停后退出：设状态为 QUEUED，加入暂停队列
                    _set_queued_status(eid)
                    _paused_evals.append(eid)
            try:
                _try_dispatch()
            except RuntimeError:
                pass  # executor 已关闭（pod 关闭中）
        fut.add_done_callback(_done_cb)


def _pause_excess(target: int):
    """暂停最晚创建的任务，使运行数降至 target。

    对最晚创建的任务设 cancel_requested，任务在下一个 _check_cancel
    阶段边界退出（TaskCancelledError）。done callback 将状态设为 QUEUED，
    并加入 _paused_evals 队列（优先于新任务调度）。
    """
    to_pause = []
    with _running_lock:
        # 非暂停中的任务，最晚创建的在最后
        candidates = [eid for eid in _running_futures if eid not in _pausing_eids]
        while len(candidates) > target:
            eid = candidates.pop()
            _pausing_eids.add(eid)
            to_pause.append(eid)
    for eid in to_pause:
        es.set_cancel(eid)  # 通知任务在下一个阶段边界退出
        log("THREAD", f"{eid} 已暂停（并发数减少）")


def _set_queued_status(eid: str):
    """任务被暂停后，将 DB 状态设为 QUEUED。"""
    try:
        from ...infrastructure.database import connect
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            cur.execute("SELECT evaluation_status FROM evaluation WHERE evaluation_id=%s", (eid,))
            row = cur.fetchone()
            status = row[0] if row else "UNKNOWN"
            if status not in _TERMINAL_EVALUATION_STATUSES:
                cur.execute("UPDATE evaluation SET evaluation_status='QUEUED' WHERE evaluation_id=%s", (eid,))
                conn.commit()
                log("THREAD", f"{eid} 已暂停，状态 {status} → QUEUED")
            else:
                log("THREAD", f"{eid} 暂停时已终态 {status}，不覆盖")
        finally:
            conn.close()
    except Exception as e:
        log("THREAD", f"{eid} 设置 QUEUED 失败: {e}")


def _submit_eval(evaluation_id: str, fn) -> None:
    """提交评测任务到队列。保证一个 evaluation_id 只有一个在运行的线程。

    新任务加入 _pending_evals 队列，由 _try_dispatch() 调度。
    如果该 evaluation_id 已在暂停队列中，移至新任务队列（force retry 场景）。
    """
    with _running_lock:
        # 从暂停队列移除（force retry 暂停中的任务）
        try:
            _paused_evals.remove(evaluation_id)
        except ValueError:
            pass
        # 从待调度队列移除
        for item in list(_pending_evals):
            if item[0] == evaluation_id:
                _pending_evals.remove(item)
                break
        # 取消旧线程
        old = _running_futures.pop(evaluation_id, None)
        if old is not None:
            old.cancel()
            _pausing_eids.discard(evaluation_id)
            log("THREAD", f"{evaluation_id} 旧线程被替换（force retry）")
        _pending_evals.append((evaluation_id, fn))
        log("THREAD", f"_submit_eval: {evaluation_id} 加入队列 "
              f"(running={len(_running_futures)}, pausing={len(_pausing_eids)}, "
              f"pending={len(_pending_evals)}, paused={len(_paused_evals)}, max={_conc_get('max_concurrent_evals')})")
    _try_dispatch()


def _submit_paused_eval(evaluation_id: str):
    """将暂停的评测加入暂停队列（pod 重启后恢复）。"""
    with _running_lock:
        if evaluation_id in _running_futures:
            return  # 已在线程池
        if evaluation_id in _paused_evals:
            return  # 已在暂停队列
        _paused_evals.append(evaluation_id)
    _try_dispatch()


def _run_eval(evaluation_id: str, source: str, *, resume: bool = False):
    """统一后台评测执行逻辑（create / retry / resume 共用）。

    1. set_eval_ctx
    2. 原子 UPDATE 获取状态锁（跨 worker 只有一个能跑）
    3. _V2Orchestrator().run()
    4. catch TaskCancelledError / Exception → _record_background_failure
    5. finally clear_eval_ctx + clear_progress + cleanup_trace_cache

    Args:
        evaluation_id: 评测 ID。
        source: 失败日志来源标识（"EVAL FAILED" / "EVAL RETRY FAILED" / "EVAL RESUME FAILED"）。
        resume: True=续跑模式（状态锁条件含 CREATED/QUEUED/RUNNING+各阶段），
                False=新建/重试模式（状态锁条件含 CREATED/CANCEL_REQUESTED/FAILED/CANCELLED）。
    """
    from ...infrastructure.database import connect
    set_eval_ctx(evaluation_id)
    log("THREAD", f"_run_eval({source}): {evaluation_id} 开始执行")
    try:
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            if resume:
                _stuck = ('CREATED', 'QUEUED') + tuple(RUNNING_STATES)
                placeholders = ','.join(['%s'] * len(_stuck))
                cur.execute(
                    f"UPDATE evaluation SET evaluation_status='RUNNING', "
                    f"started_at=NOW(3), finished_at=NULL, error_message=NULL, cancel_requested=0 "
                    f"WHERE evaluation_id=%s AND evaluation_status IN ({placeholders})",
                    (evaluation_id, *_stuck))
            else:
                cur.execute(
                    "UPDATE evaluation SET evaluation_status='RUNNING', "
                    "started_at=NOW(3), finished_at=NULL, error_message=NULL, cancel_requested=0 "
                    "WHERE evaluation_id=%s AND evaluation_status IN "
                    "('CREATED','CANCEL_REQUESTED','FAILED','CANCELLED')",
                    (evaluation_id,))
            if cur.rowcount == 0:
                log("EVAL", f"{evaluation_id} 已被其他 worker 接管，退出")
                return
        finally:
            conn.close()
        try:
            _V2Orchestrator().run(evaluation_id)
        except _V2TaskCancelledError:
            log("EVAL", f"{evaluation_id} 被取消（force retry 替换）")
            _mark_cancelled_if_running(evaluation_id)
        except Exception as e:
            if isinstance(e, RuntimeError) and "cannot schedule new futures" in str(e):
                log("EVAL", f"{evaluation_id} 失败：解释器正在关闭（pod 终止），标记 FAILED 等待重启后续跑")
                _record_background_failure(evaluation_id, e, source)
            else:
                import traceback
                traceback.print_exc()
                _record_background_failure(evaluation_id, e, source)
    finally:
        clear_eval_ctx()
        es.clear_progress(evaluation_id)
        es._cleanup_trace_cache(evaluation_id)


def _record_background_failure(evaluation_id: str, error: Exception, source: str) -> None:
    """Mark an in-progress evaluation failed without clobbering a final report.

    A late exception can occur after ``run()`` has persisted its report and
    transitioned the evaluation to a terminal state.  In that case the report
    is usable; overwriting the state with FAILED makes reopening it impossible.
    """
    # 写异常日志文件（独立文件，只写异常）
    log_error(evaluation_id, source, error)

    from ...infrastructure.database import connect
    err_msg = str(error)

    def _mark_failed_db(cur):
        cur.execute("SELECT evaluation_status FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
        row = cur.fetchone()
        phase = row[0] if row else "UNKNOWN"
        if phase in _TERMINAL_EVALUATION_STATUSES:
            log(source, f"忽略终态后的异常: {evaluation_id} status={phase}: {err_msg}")
            return
        log(source, f"{evaluation_id} at {phase}: {err_msg}")
        cur.execute("UPDATE evaluation SET evaluation_status='FAILED', "
                    "error_message=%s, finished_at=NOW(3) "
                    "WHERE evaluation_id=%s", (f"[{phase}] {err_msg}", evaluation_id))

    try:
        es._db_query(_mark_failed_db)
    except Exception as db_error:
        log(source, f"记录失败状态失败: {db_error}")


class CreateRequest(BaseModel):
    """简化版创建请求 — 只传项目 ID + 任务 ID，trace 自动发现。"""
    evaluation_id: str
    evaluation_name: str | None = None
    kg_project_id: str = ""
    kg_task_id: str = ""
    source: str = "platform"  # platform | his（HIS 只能由系统自动发起）
    benchmark_source: str = "vuln_center"  # "vbench_zip" | "vuln_center" | "his"
    benchmark_set_id: str | None = None  # 默认=kg_project_id
    vc_source_task_id: str | None = None
    eval_mode: str = "dev"  # "dev"（开发态） | "runtime"（运行态）


app = FastAPI(title="Athena Eval Engine", version="0.1.0")
app.include_router(web_router)
app.include_router(platform_router)
app.include_router(vbench_router)
app.include_router(sys_router)

# 挂载 v2 路由（数据源配置 + 报告端点 + 问题单端点）
from ...v2.api import create_v2_app
create_v2_app(app)

# v2 pipeline：替代 v1 es.run()，启用 v2 编排器
from ...v2.pipeline.orchestrator import Orchestrator as _V2Orchestrator
from ...v2.pipeline.status_manager import TaskCancelledError as _V2TaskCancelledError


# 目标 fd 上限：220 LLM 并发 + Athena 轮询 + MySQL 池 + trace 文件，
# 峰值数百。取 65536 留足余量（镜像默认 soft limit 只有 1024）。
_TARGET_NOFILE = 65536


def _raise_nofile_limit() -> None:
    """启动时主动抬高 fd 上限，不依赖部署配置。

    容器默认 soft limit 常为 1024（hard 通常 524288+），220 并发 LLM
    + 知识库轮询 + DB 池的峰值会顶到上限。Dockerfile 里的
    `ulimit -n` 只影响那一个 shell 会话，换个部署方式就失效，
    所以在进程内再设一次（只抬 soft，不超过 hard）。
    """
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = _TARGET_NOFILE if hard == resource.RLIM_INFINITY \
            else min(_TARGET_NOFILE, hard)
        if soft >= target:
            log("STARTUP", f"fd 上限已是 {soft}，无需调整")
            return
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        log("STARTUP", f"fd 上限已提升: {soft} → {target}（hard={hard}）")
    except Exception as e:
        # 提不上去不阻断启动，但必须留痕——出现 Too many open files 时
        # 需要知道是没提到还是真的泄漏
        log("STARTUP", f"fd 上限提升失败（当前仍为原值）: "
                       f"{type(e).__name__}: {e}")


@app.on_event("startup")
def _on_startup():
    # 最先抬 fd 上限，后续所有线程/连接都受益
    _raise_nofile_limit()
    # 先启动独立健康检查端口（8091），让 probe 尽快通过
    from ...infrastructure.health_server import start as _start_health
    _start_health(8091)
    # resume_stuck_evaluations 在后台线程跑，不阻塞 startup
    # 它会做 schema migration + DB 查询 + 续跑评测，可能耗时数秒
    _resume_thread = threading.Thread(target=resume_stuck_evaluations, name="resume-stuck", daemon=True)
    _resume_thread.start()
    # 项目/任务漏洞统计定时采集（每天 6:00/12:00/17:00）
    from ...v2.sync.project_task_sync import schedule_loop as _sync_loop
    _sync_thread = threading.Thread(target=_sync_loop, name="project-task-sync", daemon=True)
    _sync_thread.start()
    # 日报定时发送（每天 09:00，小鲁班）
    from ...v2.notify.scheduler import schedule_loop as _notify_loop
    _notify_thread = threading.Thread(target=_notify_loop, name="daily-notify", daemon=True)
    _notify_thread.start()


@app.on_event("shutdown")
def _on_shutdown():
    from ...infrastructure.health_server import stop as _stop_health
    _stop_health()


def resume_stuck_evaluations():
    """Pod 重启后自动续跑卡住的评测。

    状态在 RUNNING_STATES 里的评测 = 后台线程已死（pod 重启），但 DB 里还显示运行中。
    重新提交到线程池，run() 会检查 facts 是否已存在自动跳过已完成的阶段。
    CREATED 状态 + 有 snapshot = create() 已完成但未被线程池捡到，续跑。
    CREATED 状态 + 无 snapshot = create() 半途失败，标记 FAILED 清理。
    """
    # 执行 schema 迁移 + 加载系统参数 + 续跑卡住的评测
    try:
        from ...v2.infra.migrations import run_migrations
        run_migrations()
        from .benchmark_system import load_system_config
        load_system_config()
        from ...infrastructure.database import connect
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            # CREATED + 有 snapshot = create() 完成但未被线程池捡到（如 pod 重启），续跑
            cur.execute(
                "SELECT e.evaluation_id FROM evaluation e "
                "INNER JOIN evaluation_snapshot s ON e.evaluation_id = s.evaluation_id "
                "WHERE e.evaluation_status='CREATED'")
            created_with_snapshot = cur.fetchall()
            for (eid,) in created_with_snapshot:
                log("STARTUP", f"{eid} (was CREATED, has snapshot) → 续跑")
                _submit_eval(eid, lambda eid=eid: _run_bg_resume(eid))
            # CREATED + 无 snapshot = create() 半途失败，标记 FAILED
            cur.execute(
                "SELECT e.evaluation_id FROM evaluation e "
                "LEFT JOIN evaluation_snapshot s ON e.evaluation_id = s.evaluation_id "
                "WHERE e.evaluation_status='CREATED' AND s.evaluation_id IS NULL")
            created_rows = cur.fetchall()
            for (eid,) in created_rows:
                log("STARTUP", f"{eid} (was CREATED, no snapshot) → 标记 FAILED（create 未完成）")
                cur.execute("UPDATE evaluation SET evaluation_status='FAILED', "
                            "error_message=%s, finished_at=NOW(3) WHERE evaluation_id=%s",
                            ("create() 未完成（无 snapshot），评测创建失败", eid))
            # QUEUED = 暂停的评测，加入暂停队列（优先于新任务调度）
            cur.execute("SELECT evaluation_id FROM evaluation WHERE evaluation_status='QUEUED'")
            queued_rows = cur.fetchall()
            for (eid,) in queued_rows:
                log("STARTUP", f"{eid} (was QUEUED) → 加入暂停队列")
                _submit_paused_eval(eid)
            # RUNNING_STATES = 线程已死但 DB 还显示运行中，续跑
            stuck_states = tuple(RUNNING_STATES)
            placeholders = ','.join(['%s'] * len(stuck_states))
            cur.execute(f"SELECT evaluation_id, evaluation_status FROM evaluation "
                        f"WHERE evaluation_status IN ({placeholders})", stuck_states)
            stuck = cur.fetchall()
            if stuck:
                log("STARTUP", f"发现 {len(stuck)} 个卡住的评测，准备续跑:")
                for eid, status in stuck:
                    log("STARTUP", f"{eid} (was {status}) → 续跑")
                    _submit_eval(eid, lambda eid=eid: _run_bg_resume(eid))
            else:
                log("STARTUP", f"无卡住的评测")
        finally:
            conn.close()
    except Exception as e:
        log("STARTUP", f"启动初始化失败（迁移/配置/续跑）: {e}")
        # 迁移失败时不上报卡住评测——schema 不一致时续跑会 500
        # pod 仍启动（健康检查通过），但评测不可用，需人工排查


def _run_bg_resume(evaluation_id: str):
    """续跑单个评测。"""
    _run_eval(evaluation_id, "EVAL RESUME FAILED", resume=True)


@app.get("/health")
async def health():
    # liveness probe 端点：不加锁、不做 I/O，避免 GIL 竞争时事件循环被阻塞
    # 详细运行状态请用 /api/v1/evaluations/running
    return {"status": "ok"}


@app.get("/api/v1/evaluations/running")
async def get_running():
    """查看当前正在运行的评测任务（DB-based，跨 worker 一致）。"""
    from ...infrastructure.database import connect
    conn = await asyncio.to_thread(connect, autocommit=True)
    try:
        cur = conn.cursor()
        await asyncio.to_thread(cur.execute,
            "SELECT evaluation_id FROM evaluation WHERE evaluation_status NOT IN "
            "('CREATED','COMPLETED','COMPLETED_WITH_WARNINGS','FAILED','CANCELLED','CANCEL_REQUESTED','QUEUED')")
        rows = cur.fetchall()
    finally:
        conn.close()
    ids = [r[0] for r in rows]
    return {"running_count": len(ids), "evaluation_ids": ids}


def _record_start_failure(project_id: str, task_id: str, evaluation_id: str,
                          error: Exception) -> None:
    """记录 create() 失败的启动尝试。

    create() 在写 evaluation 行之前就可能失败（如未发现 trace），失败后 DB
    没有任何评测记录，平台任务详情页只能显示「未评测」，操作者会反复启动。
    这里按 (project_id, task_id) 持久化最近一次失败信息。
    """
    if not project_id or not task_id:
        return

    def _do(cur):
        cur.execute(
            "INSERT INTO evaluation_start_failure "
            "(project_id, task_id, attempt_count, last_evaluation_id, "
            " last_error, last_failed_at) "
            "VALUES (%s,%s,1,%s,%s,NOW(3)) "
            "ON DUPLICATE KEY UPDATE attempt_count=attempt_count+1, "
            "last_evaluation_id=VALUES(last_evaluation_id), "
            "last_error=VALUES(last_error), last_failed_at=NOW(3)",
            (project_id, task_id, evaluation_id or "", str(error)))

    try:
        # 失败响应不能因 DB 重试而长时间挂起：最多重试 1 次
        es._db_query(_do, _retries=2)
    except Exception as e:
        log("EVAL", f"记录启动失败信息失败: {e}")


def _clear_start_failure(project_id: str, task_id: str) -> None:
    """启动成功后清除该任务的失败标记。"""
    if not project_id or not task_id:
        return

    def _do(cur):
        cur.execute(
            "DELETE FROM evaluation_start_failure "
            "WHERE project_id=%s AND task_id=%s",
            (project_id, task_id))

    try:
        es._db_query(_do)
    except Exception as e:
        log("EVAL", f"清除启动失败信息失败: {e}")


_MAX_TASK_AGE_MONTHS = 3.5
# 任务结束需满 2 天才可创建测评——结束初期漏洞统计/人工确认仍在变化
_MIN_TASK_AGE_DAYS = 2


def _months_ago(dt: datetime, months: float) -> datetime:
    """同一天往前推 N 个自然月（月末自动收敛到目标月最后一天）。

    N 支持小数：整数部分按自然月回退，小数部分按 1 月≈30 天折算
    （例如 3.5 个月 = 3 个自然月 + 15 天）。
    """
    whole = int(months)
    month = dt.month - whole
    year = dt.year
    while month <= 0:
        month += 12
        year -= 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    result = dt.replace(year=year, month=month, day=day)
    frac = months - whole
    if frac > 0:
        result -= timedelta(days=round(frac * 30))
    return result


def _parse_task_time(value) -> datetime | None:
    """解析平台返回的任务时间：兼容 ISO、空格分隔和纯日期三种格式。"""
    text = str(value or "").strip()
    if not text:
        return None
    # 纯日期按当天 23:59:59 处理，避免“刚好满 3.5 个月”被误判为过期
    if len(text) == 10:
        try:
            return datetime.strptime(text, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59)
        except ValueError:
            pass
    text = text.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    for fmt, cut in (("%Y-%m-%d %H:%M:%S", 19),
                     ("%Y-%m-%dT%H:%M:%S", 19),
                     ("%Y-%m-%d", 10)):
        try:
            return datetime.strptime(text[:cut], fmt)
        except ValueError:
            continue
    return None


def _task_finished_at(project_id: str, task_id: str) -> str:
    """读取任务结束时间：先查同步汇总表，缺失时回退平台实时任务列表。"""
    if not project_id or not task_id:
        return ""

    def _do(cur):
        cur.execute(
            "SELECT task_finished_at FROM project_task_summary "
            "WHERE project_id=%s AND task_id=%s",
            (project_id, task_id))
        row = cur.fetchone()
        return row[0] if row else ""

    try:
        finished = es._db_query(_do)
    except Exception as e:
        log("EVAL", f"读取任务结束时间失败 {project_id}/{task_id}: {e}")
        finished = ""
    if finished:
        return str(finished)

    try:
        from ...application import platform_service as ps
        for task in ps.get_tasks(project_id):
            if str(task.get("id") or "") == str(task_id):
                return str(task.get("finished_at") or "")
    except Exception as e:
        log("EVAL", f"平台查询任务结束时间失败 {project_id}/{task_id}: {e}")
    return ""


def _assert_task_not_expired(project_id: str, task_id: str) -> None:
    """任务结束超过 3.5 个月时禁止创建测评。"""
    finished = _task_finished_at(project_id, task_id)
    dt = _parse_task_time(finished)
    if dt is None:
        return
    now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
    if dt < _months_ago(now, _MAX_TASK_AGE_MONTHS):
        raise ValueError(
            f"任务 {task_id} 结束时间为 {finished}，"
            f"已超过 {_MAX_TASK_AGE_MONTHS} 个月，不能创建测评任务")


def _assert_task_finished(project_id: str, task_id: str) -> None:
    """任务未结束（无结束时间）时禁止创建测评。

    漏洞数据随任务结束才定稿——任务运行中统计会持续变化，
    未结束就开测会测到中间态数据。
    """
    finished = _task_finished_at(project_id, task_id)
    if not _parse_task_time(finished):
        raise ValueError(
            f"任务 {task_id} 尚未结束（无结束时间），不能创建测评任务")


def _task_confirmation_complete(project_id: str, task_id: str) -> bool:
    """任务漏洞是否已全部人工确认（确认率 100%）。

    全部确认 = 漏洞数据已定稿，无需等待 2 天定稿窗口。
    """
    def _do(cur):
        cur.execute(
            "SELECT vuln_total, confirmed_vulnerable, "
            "       confirmed_not_vulnerable, confirmed_fp "
            "FROM project_task_summary "
            "WHERE project_id=%s AND task_id=%s",
            (project_id, task_id))
        return cur.fetchone()

    try:
        row = es._db_query(_do)
    except Exception as e:
        log("EVAL", f"读取任务确认统计失败 {project_id}/{task_id}: {e}")
        return False
    if not row:
        return False
    total = int(row[0] or 0)
    confirmed = int(row[1] or 0) + int(row[2] or 0) + int(row[3] or 0)
    return total > 0 and confirmed >= total


def _assert_task_finished_long_enough(project_id: str,
                                      task_id: str) -> None:
    """任务结束未满 2 天时禁止创建测评（确认率 100% 除外）。

    任务结束后初期，漏洞统计与人工确认仍在变化——需满
    ``_MIN_TASK_AGE_DAYS`` 天（数据定稿窗口）才可创建测评；
    确认率 100%（全部人工确认）= 数据已定稿，豁免等待。
    """
    finished = _task_finished_at(project_id, task_id)
    dt = _parse_task_time(finished)
    if dt is None:
        return
    now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
    if (now - dt) < timedelta(days=_MIN_TASK_AGE_DAYS):
        if _task_confirmation_complete(project_id, task_id):
            log("EVAL", f"任务 {task_id} 确认率 100%，豁免 "
                        f"{_MIN_TASK_AGE_DAYS} 天定稿窗口")
            return
        raise ValueError(
            f"任务 {task_id} 结束时间为 {finished}，结束未满 "
            f"{_MIN_TASK_AGE_DAYS} 天（数据定稿窗口；确认率 100% 除外），"
            f"不能创建测评任务")


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_EVAL_MODE_LABELS = {"dev": "开发态", "runtime": "运行态"}


def _existing_eval_mode(evaluation_id: str) -> str:
    """读既有评测的 eval_mode（evaluation_snapshot.config_json.manifest）。"""
    def _do(cur):
        cur.execute(
            "SELECT config_json FROM evaluation_snapshot "
            "WHERE evaluation_id=%s ORDER BY snapshot_id DESC LIMIT 1",
            (evaluation_id,))
        r = cur.fetchone()
        return r[0] if r else None

    try:
        cfg = es._db_query(_do)
    except Exception as e:
        log("EVAL", f"读取评测快照失败 {evaluation_id}: {e}")
        return ""
    if not cfg:
        return ""
    try:
        import json as _json
        return str((_json.loads(cfg).get("manifest") or {})
                    .get("eval_mode") or "")
    except Exception:
        return ""


def _assert_evaluation_slot_free(task_id: str, eval_mode: str) -> None:
    """一个奇美拉任务最多两条评测：开发态一条 + 运行态一条。

    同一任务已存在同 eval_mode 的评测 → 拒绝（消息带既有评测 ID，
    需先在评测列表删除旧评测再重建——重新测评/标注变化的重建走同流程）。
    """
    mode = str(eval_mode or "").strip().lower()

    def _do(cur):
        cur.execute(
            "SELECT evaluation_id, evaluation_status FROM evaluation "
            "WHERE task_id=%s",
            (task_id,))
        return cur.fetchall()

    try:
        rows = es._db_query(_do)
    except Exception as e:
        log("EVAL", f"查询任务既有评测失败 {task_id}: {e}")
        return

    for eid, status in rows or []:
        if _existing_eval_mode(eid) == mode:
            label = _EVAL_MODE_LABELS.get(mode, mode or "未知")
            raise ValueError(
                f"任务 {task_id} 已有{label}评测 {eid}（状态 {status}）；"
                f"同一任务每种模式（开发态/运行态）最多一条，"
                f"如需重建请先在评测列表删除旧评测")


def _dir_has_files(path: str) -> bool:
    """目录（含子目录）下是否至少有一个文件。"""
    for _, _, files in os.walk(path):
        if files:
            return True
    return False


def _resolve_source_dir(root: str, project_id: str, path: str) -> str:
    """平台 input 路径 → 本地目录：绝对路径直接用，相对路径按项目根拼接。"""
    if os.path.isabs(path):
        return path
    return os.path.join(root, str(project_id), path.lstrip("/"))


def _assert_source_exists(project_id: str, task_id: str) -> None:
    """任务源码目录不存在或为空时禁止创建测评。

    源码目录以平台任务 inputs 为准（input_type=code/software 的 target_path），
    并兼容旧版 user_input/software/<task_id> 上传布局。
    """
    if not project_id or not task_id:
        return
    if not _SAFE_ID_RE.match(str(project_id)) or \
            not _SAFE_ID_RE.match(str(task_id)):
        raise ValueError("项目/任务 ID 含非法字符，不能创建测评任务")

    root = os.path.abspath(DATA_ROOT)
    # dev 环境 DATA_ROOT 未挂载（走 kubectl exec），无法做本地路径校验
    if not os.path.isdir(root):
        log("EVAL", f"DATA_ROOT 不可用，跳过源代码存在性校验: {root}")
        return

    from ...application import platform_service as ps
    checked: list[str] = []
    try:
        source_paths = ps.get_task_source_paths(project_id, task_id)
    except Exception as e:
        log("EVAL", f"解析任务源码目录失败 {project_id}/{task_id}: {e}")
        source_paths = []
    for p in source_paths:
        source_dir = _resolve_source_dir(root, project_id, p)
        checked.append(source_dir)
        if os.path.isdir(source_dir) and _dir_has_files(source_dir):
            return

    # 兼容旧布局：user_input/software/<task_id>
    legacy_dir = os.path.join(root, str(project_id),
                              "user_input", "software", str(task_id))
    checked.append(legacy_dir)
    if os.path.isdir(legacy_dir) and _dir_has_files(legacy_dir):
        return

    raise ValueError(
        f"任务 {task_id} 的源代码目录不存在或为空"
        f"（{', '.join(checked)}），不能创建测评任务")


_SLOT_LOCK_GUARD = threading.Lock()
_SLOT_LOCKS: dict[tuple, threading.Lock] = {}


def _slot_lock(task_id: str, eval_mode: str) -> threading.Lock:
    """同（任务,模式）创建槽位的串行锁。

    快速双击/并发创建同一任务同模式的两条评测时，「先查后插」
    门禁存在竞态窗口（校验含秒级平台 API 回退查询，窗口很宽）。
    串行化后第二个请求等第一个完成，门禁必命中 → 同模式重复被拒。
    """
    key = (str(task_id), str(eval_mode or "").strip().lower())
    with _SLOT_LOCK_GUARD:
        return _SLOT_LOCKS.setdefault(key, threading.Lock())


@app.post("/api/v1/evaluations")
def create_evaluation(req: CreateRequest):
    # HIS 源只能由系统自动测评创建，界面/接口均不允许手工新建
    if str(req.source or "platform").strip().lower() == "his":
        raise HTTPException(
            status_code=400,
            detail="HIS 源只能由系统自动发起测评，不支持通过新建测评页面创建")
    # 槽位锁内完成「校验 + 写库 + 提交」：快速双击/并发重复创建
    # 在锁上排队，第二个的槽位门禁必命中第一个的写入
    with _slot_lock(req.kg_task_id, req.eval_mode):
        try:
            _assert_task_finished(req.kg_project_id, req.kg_task_id)
            _assert_task_finished_long_enough(req.kg_project_id, req.kg_task_id)
            _assert_task_not_expired(req.kg_project_id, req.kg_task_id)
            _assert_evaluation_slot_free(req.kg_task_id, req.eval_mode)
            _assert_source_exists(req.kg_project_id, req.kg_task_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        try:
            es.create(es.CreateRequest(evaluation_id=req.evaluation_id,
                                       evaluation_name=req.evaluation_name,
                                       kg_project_id=req.kg_project_id,
                                       kg_task_id=req.kg_task_id,
                                       source=req.source,
                                       benchmark_source=req.benchmark_source,
                                       benchmark_set_id=req.benchmark_set_id,
                                       vc_source_task_id=req.vc_source_task_id,
                                       eval_mode=req.eval_mode))
        except Exception as e:
            _record_start_failure(req.kg_project_id, req.kg_task_id,
                                  req.evaluation_id, e)
            raise HTTPException(status_code=400, detail=str(e))

        _clear_start_failure(req.kg_project_id, req.kg_task_id)
        # 不再同步设 RUNNING——由 _run_eval 的原子 UPDATE 处理（跨 worker 同步）
        # 提交到线程池排队运行（最多 3 并发，超出自动排队）
        def _run_bg():
            _run_eval(req.evaluation_id, "EVAL FAILED")
        _submit_eval(req.evaluation_id, _run_bg)
        return {"evaluation_id": req.evaluation_id, "status": "QUEUED"}


@app.delete("/api/v1/evaluations/{evaluation_id}")
def delete_evaluation(evaluation_id: str):
    """删除评测：清除该评测的全部数据（不可恢复）。"""
    from ...infrastructure.database import connect
    conn = connect(autocommit=True)
    _deleted_case_ids: list[str] = []
    _deleted_pairs: list[tuple[str, str]] = []
    try:
        cur = conn.cursor()
        cur.execute("SET FOREIGN_KEY_CHECKS=0")
        # 先记下该评测的问题单 (case_id, task_id)——删除后据此回收
        # per-case 根因缓存（缓存按任务 ID 分目录）
        cur.execute(
            "SELECT DISTINCT case_id, task_id FROM dts_issue "
            "WHERE evaluation_id=%s", (evaluation_id,))
        _deleted_pairs = [(r[0], r[1] or "") for r in cur.fetchall() if r[0]]
        _deleted_case_ids = sorted({c for c, _ in _deleted_pairs})
        # 用 evaluation_id 的表
        eid_tables = [
            "finding_benchmark_match", "outcome_fact", "knowledge_interaction_fact",
            "tool_action_fact", "resource_fact", "task_run", "trace_source",
            "evaluation_report", "dts_issue", "knowledge_access_detail",
            "evaluation_summary",
        ]
        for t in eid_tables:
            cur.execute(f"DELETE FROM {t} WHERE evaluation_id=%s", (evaluation_id,))
        # 用 calculation_run_id 的表
        cr_tables = ["evaluation_population_snapshot", "evaluation_calculation_run"]
        for t in cr_tables:
            try:
                cur.execute(f"DELETE FROM {t} WHERE calculation_run_id LIKE %s", (f"CR-{evaluation_id}%",))
            except Exception:
                pass
        # 最后删 snapshot + evaluation
        cur.execute("DELETE FROM evaluation_snapshot WHERE evaluation_id=%s", (evaluation_id,))
        cur.execute("DELETE FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
        cur.execute("SET FOREIGN_KEY_CHECKS=1")
        log("DELETE", f"评测 {evaluation_id} 已删除")
    finally:
        conn.close()
    # 删除报告文件（旧 HTML + JSON）
    try:
        import glob as _glob
        for _f in _glob.glob(os.path.join(REPORTS_DIR, f"{evaluation_id}*")):
            os.remove(_f)
    except Exception:
        pass
    # 回收 per-case 根因缓存：只删已不再被任何问题单引用的 case
    # （同一 case 可能出现在其他评测中；重跑路径不经过这里，缓存照常复用）
    try:
        if _deleted_pairs:
            _conn = connect(autocommit=True)
            try:
                _cur = _conn.cursor()
                _ph = ",".join(["%s"] * len(_deleted_case_ids))
                _cur.execute(
                    f"SELECT DISTINCT case_id FROM dts_issue "
                    f"WHERE case_id IN ({_ph})", tuple(_deleted_case_ids))
                _still = {r[0] for r in _cur.fetchall()}
            finally:
                _conn.close()
            _by_task: dict[str, list[str]] = {}
            for _cid, _tid in _deleted_pairs:
                if _cid not in _still:
                    _by_task.setdefault(_tid, []).append(_cid)
            if _by_task:
                from ...v2.lifecycle.root_cause_analyzer import cleanup_case_cache
                for _tid, _cids in _by_task.items():
                    cleanup_case_cache(_tid, _cids)
    except Exception as e:
        log("DELETE", f"清理根因缓存失败（不阻断）: {e}")
    return {"status": "ok", "evaluation_id": evaluation_id}


@app.post("/api/v1/evaluations/{evaluation_id}/retry")
def retry_evaluation(evaluation_id: str, force: bool = False,
                     full: bool = False):
    """重试失败的评测：删除全部数据，重新解析+计算+报告。

    force=true: 跳过状态检查，强制重跑（用于任务挂了但状态卡在运行中的情况）。
    full=true: 全量重跑——先清空该任务（manifest.kg_task_id）的 per-case
    根因缓存，重跑时全部 case 走当前 prompt 重新 LLM 分析；默认（增量）
    复用标注未变 case 的既有根因结论，只对缓存未命中的 case 跑 LLM。
    """
    try:
        from ...infrastructure.database import connect

        # Step 0: 检查当前状态 — 运行中禁止重跑，避免并发写冲突
        _RUNNING_STATES = tuple(RUNNING_STATES)
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            cur.execute("SELECT evaluation_status FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"evaluation {evaluation_id} not found")
            is_running = row[0] in _RUNNING_STATES
            if is_running and not force:
                raise HTTPException(status_code=409,
                                   detail=f"evaluation {evaluation_id} is running (status={row[0]}), "
                                         f"retry not allowed. Wait for completion, delete first, "
                                         f"or retry with ?force=true to force.")
        finally:
            conn.close()

        # Step 0a: 校验 manifest 里的任务仍然有效（未被平台删除）。
        # 任务删除后告警中心会隐藏其 case，重跑必然在 INGESTING 因基线为空失败；
        # 必须在任何清理/取消动作之前拦住，避免白删已有结果。
        import json as _json
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            cur.execute("SELECT config_json FROM evaluation_snapshot WHERE evaluation_id=%s",
                        (evaluation_id,))
            snap_row = cur.fetchone()
        finally:
            conn.close()
        manifest: dict = {}
        if snap_row:
            snap_cfg = _json.loads(snap_row[0]) if isinstance(snap_row[0], str) else snap_row[0]
            manifest = (snap_cfg or {}).get("manifest", {}) or {}
            _pid = manifest.get("kg_project_id") or ""
            _tid = manifest.get("kg_task_id") or ""
            if manifest.get("source") == "his":
                # HIS 任务不在平台侧，不能用 is_task_alive 校验；
                # 以本地快照是否仍有该任务为准（全量拉取成功后写入）。
                _exists = False
                _conn_h = connect(autocommit=True)
                try:
                    _cur_h = _conn_h.cursor()
                    _cur_h.execute(
                        "SELECT 1 FROM his_task_summary WHERE task_id=%s LIMIT 1",
                        (_tid,))
                    _exists = _cur_h.fetchone() is not None
                finally:
                    _conn_h.close()
                if not _exists:
                    raise ValueError(
                        f"HIS 快照中没有任务 {_tid}（project={_pid}）。"
                        f"请先在 HIS 源页面全量拉取，再重试本次评测。")
            elif _pid and _tid:
                from ...application.platform_service import is_task_alive
                try:
                    task_alive = is_task_alive(_pid, _tid)
                except Exception as e:
                    raise ValueError(
                        f"无法校验任务状态（project={_pid}, task={_tid}），"
                        f"为避免误删已有结果，本次重跑未启动: {e}"
                    ) from e
                if not task_alive:
                    raise ValueError(
                        f"任务 {_tid}（project={_pid}）在平台上不存在或已被删除，"
                        f"告警中心已隐藏该任务的 case，重跑必然在 INGESTING 失败；"
                        f"本次重跑未启动，已有结果未清理。"
                    )

        # Step 0b: 任务运行中 + force → 先中断旧线程，等待其真正退出后再重跑
        # 否则旧线程可能仍在写 DTS/报告，新线程同时写导致重复问题单。
        if is_running and force:
            from ...infrastructure.log_util import log as _log
            import time as _time
            es.set_cancel(evaluation_id)  # 发协作取消信号（DB cancel_requested=1）
            # 等待旧线程退出：轮询本进程 _running_futures 移除 + DB 状态离开 RUNNING_STATES
            # 跨 worker 场景本进程可能没有该线程，直接依赖 DB 状态。
            # 超时 = 180s：覆盖一次 LLM 调用（80-120s）+ 阶段边界检查，旧线程
            # 卡在 LLM 调用时取消信号要到调用结束才生效。
            _wait_timeout = 180
            _deadline = _time.time() + _wait_timeout
            _waited = 0.0
            while _time.time() < _deadline:
                _old = _running_futures.get(evaluation_id)
                _db_state = None
                _conn2 = connect(autocommit=True)
                try:
                    _cur2 = _conn2.cursor()
                    _cur2.execute("SELECT evaluation_status FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
                    _r2 = _cur2.fetchone()
                    _db_state = _r2[0] if _r2 else None
                finally:
                    _conn2.close()
                _thread_done = _old is None
                _db_left = _db_state not in _RUNNING_STATES
                if _thread_done and _db_left:
                    break
                _time.sleep(1)
                _waited += 1
            _log("RETRY", f"{evaluation_id} force retry: 等待旧线程退出 {_waited}s "
                  f"(running_futures={'None' if _running_futures.get(evaluation_id) is None else 'set'}, "
                  f"db_state={_db_state})")
            # 旧线程未在超时内退出 → 明确报错，不允许并发重跑
            # （用户要求：前一个没中断前，重跑不能进行。宁可让用户再等/再触发，
            #  也不允许两个线程同时写 DTS/报告导致重复问题单。）
            if _old is not None or _db_state in _RUNNING_STATES:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"evaluation {evaluation_id} 旧线程未在 {_waited:.0f}s 内退出 "
                        f"(running_futures={'set' if _old is not None else 'None'}, "
                        f"db_state={_db_state})，拒绝并发重跑。"
                        f"请稍后重试或再次 force 触发。"
                    ),
                )


        # Step 1: 获取 benchmark_set_id（用于清理 benchmark_item）
        bsid = None
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            cur.execute("SELECT benchmark_set_id FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
            row = cur.fetchone()
            if row:
                bsid = row[0]
        finally:
            conn.close()

        # Step 2: 清理全部数据（单连接 + FK off）
        # 基线数据、告警中心数据、benchmark_items 在 run() INGESTING 阶段重新获取/插入
        tables = [
            # 核心计算结果
            "outcome_fact", "knowledge_interaction_fact", "tool_action_fact", "resource_fact",
            # trace 与 finding
            "task_run", "trace_source", "extracted_finding", "finding_benchmark_match",
            "session_graph",
            # 生命周期分析结果
            "knowledge_access_detail",
            # 注意：dts_issue 不在此清理——重跑通过 UPSERT 保留回归数据和人工标注
            # （ON DUPLICATE KEY UPDATE 只更新分析产物，不删旧行）
            # 报告
            "evaluation_report",
            # 计算运行记录
            "evaluation_population_snapshot", "evaluation_calculation_run",
            # 排除记录与覆盖率
            "exclusion_record", "evaluation_coverage",
            # 阶段运行记录
            "evaluation_stage_run", "evaluation_job",
            # 状态转换记录
            "evaluation_state_transition",
        ]
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            cur.execute("SET FOREIGN_KEY_CHECKS=0")
            if bsid:
                cur.execute("DELETE FROM benchmark_item WHERE benchmark_set_id=%s", (bsid,))
            for t in tables:
                if t in ("evaluation_population_snapshot", "evaluation_calculation_run"):
                    cur.execute(f"DELETE FROM {t} WHERE calculation_run_id LIKE %s", (f"CR-{evaluation_id}%",))
                elif t == "evaluation_job":
                    # evaluation_job 通过 stage_run_id 关联，先查 job_id 再清 job_lease
                    cur.execute("SELECT job_id FROM evaluation_job WHERE evaluation_id=%s", (evaluation_id,))
                    job_ids = [r[0] for r in cur.fetchall()]
                    if job_ids:
                        placeholders = ",".join(["%s"] * len(job_ids))
                        cur.execute(f"DELETE FROM job_lease WHERE job_id IN ({placeholders})", job_ids)
                    cur.execute(f"DELETE FROM {t} WHERE evaluation_id=%s", (evaluation_id,))
                else:
                    cur.execute(f"DELETE FROM {t} WHERE evaluation_id=%s", (evaluation_id,))
            cur.execute("SET FOREIGN_KEY_CHECKS=1")
        except Exception as e:
            log("RETRY", f"清理数据异常: {e}")
        finally:
            conn.close()

        # Step 2b: 归档旧报告文件（不删除，改名保留）
        from datetime import datetime as _dt_r, timezone as _tz_r, timedelta as _td_r
        _tz_r = _tz_r(_td_r(hours=8))
        _archive_ts = _dt_r.now(_tz_r).strftime("%Y%m%d_%H%M%S")
        try:
            for _suffix in (".html", ".json", "_fpr.json", "_kg.json", "_fpr_match.json",
                            "_lifecycle.json", "_debug_*.json"):
                if "*" in _suffix:
                    import glob as _glob
                    for _f in _glob.glob(os.path.join(REPORTS_DIR, f"{evaluation_id}{_suffix}")):
                        _arc = os.path.join(REPORTS_DIR, f"{evaluation_id}_archive_{_archive_ts}"
                                            + _f.replace(evaluation_id, ""))
                        os.rename(_f, _arc)
                else:
                    _old = os.path.join(REPORTS_DIR, f"{evaluation_id}{_suffix}")
                    if os.path.isfile(_old):
                        _arc = os.path.join(REPORTS_DIR, f"{evaluation_id}_archive_{_archive_ts}{_suffix}")
                        os.rename(_old, _arc)
                        log("RETRY", f"归档旧报告: {_old} → {_arc}")
        except Exception:
            pass

        # Step 3: 重置状态
        conn = connect(autocommit=True)
        try:
            # 清理旧代码残留的 " | FAILED at ..." 名称后缀
            conn.cursor().execute("UPDATE evaluation SET evaluation_status=%s, "
                                "evaluation_name=SUBSTRING_INDEX(IFNULL(evaluation_name,''),' |',1), "
                                "finished_at=NULL, cancel_requested=0, error_message=NULL "
                                "WHERE evaluation_id=%s",
                                ("CREATED", evaluation_id))
        finally:
            conn.close()

        # Step 3b: 全量重跑——清空该任务的 per-case 根因缓存
        # （默认增量重跑：标注未变的 case 复用既有根因结论，不重复跑 LLM；
        #   full=true：全部 case 走当前 prompt 重新 LLM 分析。只清本任务
        #   目录，其他任务的缓存不受影响）
        if full:
            from ...v2.lifecycle.root_cause_analyzer import purge_task_cache
            _purged = purge_task_cache(manifest.get("kg_task_id") or "")
            log("RETRY", f"{evaluation_id} 全量重跑: 清空任务根因缓存 "
                      f"{_purged} 个文件"
                      f"（task={manifest.get('kg_task_id') or '_unknown'}）")

        # Step 4: 通知旧线程取消（协作取消），提交新线程到线程池
        es.set_cancel(evaluation_id)  # 通知旧线程在下一个阶段边界退出
        # 不再同步设 RUNNING——由 _run_eval 的原子 UPDATE 处理（跨 worker 同步）
        def _run_bg():
            _run_eval(evaluation_id, "EVAL RETRY FAILED")
        _submit_eval(evaluation_id, _run_bg)
        return {"evaluation_id": evaluation_id, "status": "QUEUED"}
    except Exception as e:
        import traceback as _tb
        _tb.print_exc()
        raise HTTPException(status_code=400, detail=str(e))


def _mark_cancelled_if_running(evaluation_id: str):
    """TaskCancelledError 后，如果状态仍是运行中阶段（被线程覆盖），设为 CANCELLED。

    条件 UPDATE：只覆盖运行中阶段状态，不触碰 CREATED/RUNNING（force retry 设的）
    或已终态（CANCELLED/COMPLETED/FAILED）。
    """
    from ...infrastructure.database import connect
    _RUNNING_PHASES = ('VALIDATING', 'INGESTING', 'PARSING',
                       'CASE_MATCHING', 'ROOT_CAUSE_ANALYSIS', 'RESOLVING',
                       'REPORTING', 'FINALIZING')
    try:
        conn = connect(autocommit=True)
        try:
            cur = conn.cursor()
            placeholders = ','.join(['%s'] * len(_RUNNING_PHASES))
            cur.execute(
                f"UPDATE evaluation SET evaluation_status='CANCELLED', finished_at=NOW(3) "
                f"WHERE evaluation_id=%s AND evaluation_status IN ({placeholders})",
                (evaluation_id, *_RUNNING_PHASES))
            if cur.rowcount > 0:
                log("CANCEL", f"{evaluation_id} 线程退出后状态恢复为 CANCELLED")
        finally:
            conn.close()
    except Exception as e:
        log("CANCEL", f"{evaluation_id} 设 CANCELLED 失败: {e}")


@app.post("/api/v1/evaluations/{evaluation_id}/cancel")
def cancel_evaluation(evaluation_id: str):
    """取消运行中的评测任务。

    协作式取消：设置 cancel_requested=1（线程在下一个阶段边界退出），
    同时立即将状态设为 CANCELLED（API/前端立即可见）。

    如果线程正在长 LLM 调用中，需等调用返回后到下一个 _check_cancel 才真正退出。
    线程退出后 _mark_cancelled_if_running 会修复可能被覆盖的状态。
    """
    from ...infrastructure.database import connect
    conn = connect(autocommit=True)
    try:
        cur = conn.cursor()
        cur.execute("SELECT evaluation_status FROM evaluation WHERE evaluation_id=%s", (evaluation_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"evaluation {evaluation_id} not found")
        status = row[0]
        if status in _TERMINAL_EVALUATION_STATUSES:
            raise HTTPException(status_code=409,
                               detail=f"evaluation {evaluation_id} already terminal (status={status})")
        # 1. 设 cancel_requested=1（协作取消信号，线程在下一个 _check_cancel 退出）
        es.set_cancel(evaluation_id)
        # 2. 立即设状态为 CANCELLED（API/前端可见，防止 watcher 误判僵死）
        cur.execute(
            "UPDATE evaluation SET evaluation_status='CANCELLED', finished_at=NOW(3), "
            "error_message='用户取消' WHERE evaluation_id=%s",
            (evaluation_id,))
        log("CANCEL", f"{evaluation_id} 已取消 (was {status})")
    finally:
        conn.close()

    # 3. 清理内存中的任务跟踪
    with _running_lock:
        _running_futures.pop(evaluation_id, None)
        _pausing_eids.discard(evaluation_id)
        try:
            _paused_evals.remove(evaluation_id)
        except ValueError:
            pass
        for i in range(len(_pending_evals)):
            if _pending_evals[i][0] == evaluation_id:
                del _pending_evals[i]
                break
    _try_dispatch()

    return {"evaluation_id": evaluation_id, "status": "CANCELLED"}


@app.get("/api/v1/evaluations/{evaluation_id}")
async def get_status(evaluation_id: str):
    # DB-based：不再依赖 _running_futures（多 worker 下各进程内存不共享）
    r = await asyncio.to_thread(es.get_status, evaluation_id)
    if "error" in r:
        raise HTTPException(status_code=404, detail=r["error"])
    return r


# ===== SPA catch-all：必须最后注册，确保不拦截已有路由 =====
@app.get("/{path:path}")
def serve_spa(path: str):
    if path.startswith("api/") or path.startswith("reports/") or path == "health":
        raise HTTPException(404)
    html_path = os.path.join(os.path.dirname(__file__), "..", "..", "static", "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())
