"""Schema 迁移机制。

启动时自动检查并应用未执行的迁移。每条迁移用唯一 ID 跟踪，
已应用的跳过。每条迁移在事务中执行，全部 SQL 成功（或幂等跳过）才提交并标记已应用。
真实错误回滚事务、不标记已应用，下次启动重试。
"""
from __future__ import annotations
from .database import connect
from .log_util import log

# 迁移列表：按顺序执行，每条用唯一 ID 跟踪
MIGRATIONS = [
    {
        "id": "001_evaluation_status_ai_matching",
        "desc": "evaluation_status CHECK 增加 AI_MATCHING",
        "sql": [
            "ALTER TABLE evaluation DROP CHECK evaluation_chk_1",
            "ALTER TABLE evaluation ADD CONSTRAINT evaluation_status_chk CHECK (evaluation_status IN "
            "('CREATED','QUEUED','RUNNING','VALIDATING','INGESTING','PARSING','AI_MATCHING','RESOLVING','PAIRING',"
            "'CALCULATING','STATISTICAL_ANALYSIS','DIAGNOSING','REPORTING','FINALIZING',"
            "'COMPLETED','COMPLETED_WITH_WARNINGS','FAILED',"
            "'CANCEL_REQUESTED','CANCELLING','CANCELLED'))",
        ],
    },
    {
        "id": "002_metric_result_m11_m12",
        "desc": "metric_result CHECK 增加 M11/M12",
        "sql": [
            "ALTER TABLE metric_result DROP CHECK metric_result_chk_1",
            "ALTER TABLE metric_result ADD CONSTRAINT metric_result_metric_id_chk CHECK (metric_id IN "
            "('M1','M2','M3','M4','M5','M6','M7','M8','M9','M10','M11','M12'))",
        ],
    },
    {
        "id": "003_outcome_sink_status",
        "desc": "outcome_fact resolver_status CHECK 增加 SINK_*",
        "sql": [
            "ALTER TABLE outcome_fact DROP CHECK outcome_fact_chk_8",
            "ALTER TABLE outcome_fact ADD CONSTRAINT outcome_fact_resolver_status_chk CHECK (resolver_status IN "
            "('RESOLVED','NO_FINDING','NO_UPDATE','NO_GT','BENCHMARK_UNMATCHED','PARSE_ERROR',"
            "'AI_MATCHED','AI_MATCH_ERROR','AI_AMBIGUOUS','AI_PARTIAL_MATCH','AI_UNMATCHED','NO_VALIDATION',"
            "'SINK_MATCHED','SINK_PARTIAL_MATCH','SINK_UNMATCHED'))",
        ],
    },
    {
        "id": "004_system_config_table",
        "desc": "创建 system_config 表（运行时参数持久化）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS system_config ("
            "  config_key VARCHAR(64) PRIMARY KEY,"
            "  config_value VARCHAR(512) NOT NULL,"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "005_evaluation_cancel_requested",
        "desc": "evaluation 表增加 cancel_requested 列（跨 worker 取消信号）",
        "sql": [
            "ALTER TABLE evaluation ADD COLUMN cancel_requested TINYINT(1) NOT NULL DEFAULT 0",
        ],
    },
    {
        "id": "006_extracted_finding_session_id_widen",
        "desc": "extracted_finding.session_id/verify_session_id 扩容到 VARCHAR(512)",
        "sql": [
            "ALTER TABLE extracted_finding MODIFY COLUMN session_id VARCHAR(512)",
            "ALTER TABLE extracted_finding MODIFY COLUMN verify_session_id VARCHAR(512)",
        ],
    },
    {
        # DEPRECATED: knowledge_access_detail 是旧版 L0-L7 明细表，
        # v2 pipeline 不写入；保留迁移仅为兼容存量库。
        "id": "007_knowledge_access_detail",
        "desc": "新增知识访问明细表（已废弃，v2 不写入）",
        "sql": [
            # 1. 创建 knowledge_access_detail 表
            "CREATE TABLE IF NOT EXISTS knowledge_access_detail ("
            "  access_id VARCHAR(128) PRIMARY KEY,"
            "  evaluation_id VARCHAR(64) NOT NULL,"
            "  task_run_id VARCHAR(64) NOT NULL,"
            "  task_id VARCHAR(128) NOT NULL,"
            "  event_idx INT NOT NULL,"
            "  source_system VARCHAR(32) NOT NULL"
            "    CHECK (source_system IN ('KNOWLEDGE_BASE','MEMORY_ENGINE')),"
            "  l0_origin VARCHAR(64),"
            "  l1_need_knowledge BOOLEAN,"
            "  l2_initiated BOOLEAN,"
            "  l3_query_accurate BOOLEAN,"
            "  l4_knowledge_exists BOOLEAN,"
            "  l5_retrieved BOOLEAN,"
            "  l6_used BOOLEAN,"
            "  l7_influenced BOOLEAN,"
            "  l7_method VARCHAR(32),"
            "  effect_label VARCHAR(16)"
            "    CHECK (effect_label IS NULL OR effect_label IN ('POSITIVE','NEGATIVE','NEUTRAL')),"
            "  cause_code VARCHAR(8)"
            "    CHECK (cause_code IS NULL OR cause_code IN ('A','B','C','D','E','F','G')),"
            "  query_content TEXT,"
            "  returned_content TEXT,"
            "  reasoning_ref TEXT,"
            "  judgment_conclusion TEXT,"
            "  evidence_json JSON,"
            "  evidence_file TEXT,"
            "  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  UNIQUE (task_run_id, event_idx),"
            "  INDEX idx_kad_eval (evaluation_id),"
            "  INDEX idx_kad_effect (evaluation_id, effect_label),"
            "  INDEX idx_kad_cause (evaluation_id, cause_code),"
            "  CONSTRAINT fk_kad_trun FOREIGN KEY (evaluation_id, task_run_id)"
            "    REFERENCES task_run(evaluation_id, task_run_id)"
            ") ENGINE=InnoDB CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "008_agent_datasource_config",
        "desc": "新增 Agent 数据源配置表 + 初始数据（6 条）",
        "sql": [
            # 1. 创建 agent_datasource_config 表
            "CREATE TABLE IF NOT EXISTS agent_datasource_config ("
            "  id INT AUTO_INCREMENT PRIMARY KEY,"
            "  agent_type VARCHAR(32) NOT NULL UNIQUE"
            "    CHECK (agent_type IN ('turing','argo','secmate','cvuln_verify','webvuln_verify','dataflow')),"
            "  display_name VARCHAR(64) NOT NULL,"
            "  db_type VARCHAR(16) NOT NULL"
            "    CHECK (db_type IN ('mysql','postgresql','none')),"
            "  host VARCHAR(256),"
            "  port INT,"
            "  username VARCHAR(64),"
            "  password VARCHAR(256),"
            "  database_name VARCHAR(128),"
            "  relation_tables JSON,"
            "  phase_identifier JSON,"
            "  enabled BOOLEAN NOT NULL DEFAULT TRUE,"
            "  last_connected_at DATETIME(3),"
            "  last_error TEXT,"
            "  _version INT NOT NULL DEFAULT 1,"
            "  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),"
            "  INDEX idx_adc_type (agent_type)"
            ") ENGINE=InnoDB CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            # 2. 初始数据 INSERT IGNORE（6 条）
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('turing', 'Turing MySQL', 'mysql',"
            "   'turing-app-security-mysql.secflow-ns.svc.cluster.local', 3306,"
            "   'root', 'turing_app_security_pass', 'turing_app_security',"
            "   JSON_OBJECT('task_table','turing_task','parent_field','parent_task_id','session_field','agent_session_id',"
            "               'task_type_field','task_type','agent_name_field','agent_name',"
            "               'trace_table','turing_task_trace',"
            "               'investigation_table','turing_investigation','investigation_parent_field','parent_investigation_id',"
            "               'investigation_origin_field','origin_detection_id','investigation_target_field','target_task_id',"
            "               'investigation_depth_field','depth'),"
            "   JSON_OBJECT('table','turing_task','id_field','agent_session_id','label_fields',JSON_ARRAY('agent_name','task_type')),"
            "   1)",
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('argo', 'Argo MySQL', 'mysql',"
            "   'chirmera-platform-nazhua-mysql.secflow-ns.svc.cluster.local', 3306,"
            "   'root', 'Icsl_argo', 'argo_c',"
            "   JSON_OBJECT('table','intents','session_field','session_id','fact_field','to_fact_id',"
            "               'suggestion_field','suggestion_refs','task_type_field','task_type'),"
            "   JSON_OBJECT('table','intents','id_field','session_id','label_field','task_type'),"
            "   1)",
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('secmate', 'SecMate MySQL', 'mysql',"
            "   'secmate-mysql.secflow-ns.svc.cluster.local', 3306,"
            "   'root', 'Huawei12#$', 'secmate',"
            "   JSON_OBJECT('finding_table','finding','finding_id_field','id','source_field','source_finding_id',"
            "               'vuln_type_field','vuln_type','level_field','level',"
            "               'file_path_field','file_path','fingerprint_field','fingerprint',"
            "               'task_table','task','task_tool_task_id_field','tool_task_id',"
            "               'task_external_task_id_field','external_task_id','task_file_path_field','file_path'),"
            "   JSON_OBJECT('source','trace','note','persona and finding level extracted from JSONL trace; DB has no persona field'),"
            "   1)",
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('dataflow', 'DataflowVulnScan MySQL', 'mysql',"
            "   'secflow-app-dataflow-vuln-scan-mysql.secflow-ns.svc.cluster.local', 3306,"
            "   'root', 'Huawei12#$', 'dvs_{project_id}',"
            "   JSON_OBJECT('sessions_table','dvs_task_graph_sessions','session_relpath_field','session_relpath',"
            "               'session_task_id_field','task_id','session_node_id_field','node_id',"
            "               'session_edge_id_field','edge_id','session_role_field','session_role','session_kind_field','session_kind',"
            "               'nodes_table','dvs_task_graph_nodes','node_id_field','node_id','node_task_id_field','task_id',"
            "               'node_depth_field','depth','node_primary_session_field','primary_session_relpath',"
            "               'edges_table','dvs_task_graph_edges','edge_id_field','edge_id','edge_task_id_field','task_id',"
            "               'edge_source_node_field','source_node_id','edge_target_node_field','target_node_id',"
            "               'edge_source_func_field','source_func_id','edge_target_func_field','target_func_id',"
            "               'fallback_table','orchestration','fallback_edge_id_field','edge_id','fallback_path_id_field','path_id',"
            "               'fallback_source_func_field','source_func_id','fallback_target_func_field','target_func_id',"
            "               'fallback_task_id_field','task_id'),"
            "   JSON_OBJECT('source','filename','field','analysisType',"
            "               'note','analysisType extracted from JSONL filename; DB has no direct phase identifier column'),"
            "   1)",
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('cvuln_verify', 'CVulnVerify PostgreSQL', 'postgresql',"
            "   'secflow-app-vuln-verify-v2-postgres.secflow-ns.svc.cluster.local', 5432,"
            "   'postgres', 'secflow123', 'secflow_vuln_verify_v2',"
            "   JSON_OBJECT('attempt_table','vuln_verify_attempt','attempt_id_field','id','attempt_task_id_field','task_id',"
            "               'worker_type_field','worker_type','predecessor_field','predecessor_attempt_id',"
            "               'successor_reason_field','successor_reason','status_field','status',"
            "               'task_table','vuln_verify_task','task_id_field','id','task_project_id_field','project_id',"
            "               'task_case_id_field','case_id','task_vuln_id_field','vuln_id',"
            "               'task_file_field','file','task_function_field','function',"
            "               'task_business_task_id_field','business_task_id'),"
            "   JSON_OBJECT('table','vuln_verify_attempt','id_field','id','label_field','worker_type'),"
            "   1)",
            "INSERT IGNORE INTO agent_datasource_config"
            "  (agent_type, display_name, db_type, host, port, username, password, database_name, relation_tables, phase_identifier, enabled) VALUES"
            "  ('webvuln_verify', 'WebVulnVerify (无独立DB)', 'none',"
            "   NULL, NULL, NULL, NULL, NULL,"
            "   JSON_OBJECT('source','trace','parent_field','session.parent_id','vuln_id_field','metadata.vulnerability_id'),"
            "   JSON_OBJECT('source','trace','tool_field','tool_call.name'),"
            "   1)",
        ],
    },
    {
        "id": "009_fix_argo_hostname",
        "desc": "修正 Argo MySQL 主机名拼写：chirmra → chirmera",
        "sql": [
            "UPDATE agent_datasource_config SET host='chirmera-platform-nazhua-mysql.secflow-ns.svc.cluster.local' "
            "WHERE agent_type='argo' AND host='chirmra-platform-nazhua-mysql.secflow-ns.svc.cluster.local'",
        ],
    },
    {
        "id": "010_dts_issue",
        "desc": "新增问题单表",
        "sql": [
            "CREATE TABLE IF NOT EXISTS dts_issue ("
            "  dts_id VARCHAR(64) PRIMARY KEY,"
            "  evaluation_id VARCHAR(64) NOT NULL,"
            "  task_run_id VARCHAR(64) NOT NULL,"
            "  task_id VARCHAR(128) NOT NULL,"
            "  agent_type VARCHAR(32) NOT NULL,"
            "  case_type VARCHAR(8) NOT NULL"
            "    CHECK (case_type IN ('FP','FN')),"
            "  fp_type VARCHAR(64),"
            "  cause_code VARCHAR(8) NOT NULL"
            "    CHECK (cause_code IN ('A','B','C','D','E','F','G')),"
            "  breakpoint_level VARCHAR(8) NOT NULL,"
            "  access_id VARCHAR(128),"
            "  breakpoint_desc TEXT,"
            "  evidence_uri VARCHAR(512),"
            "  root_cause TEXT,"
            "  solution TEXT,"
            "  replay_eval_id VARCHAR(64),"
            "  replay_result VARCHAR(16),"
            "  status VARCHAR(32) NOT NULL DEFAULT 'unlocated'"
            "    CHECK (status IN ('unlocated','improving','confirmed','closing','passed','failed','not_issue')),"
            "  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),"
            "  closed_at DATETIME(3),"
            "  INDEX idx_dts_eval (evaluation_id),"
            "  INDEX idx_dts_agent (agent_type),"
            "  INDEX idx_dts_status (status),"
            "  INDEX idx_dts_task (task_id),"
            "  CONSTRAINT fk_dts_trun FOREIGN KEY (evaluation_id, task_run_id)"
            "    REFERENCES task_run(evaluation_id, task_run_id)"
            ") ENGINE=InnoDB CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "011_evaluation_status_v2_merge",
        "desc": "evaluation_status CHECK 移除 LIFECYCLE_ANALYSIS/CAUSAL_CHAIN，对齐 v2 合并后阶段",
        "sql": [
            "ALTER TABLE evaluation DROP CHECK evaluation_status_chk",
            "ALTER TABLE evaluation ADD CONSTRAINT evaluation_status_chk CHECK (evaluation_status IN "
            "('CREATED','QUEUED','RUNNING','VALIDATING','INGESTING','PARSING',"
            "'CASE_MATCHING','ROOT_CAUSE_ANALYSIS','RESOLVING',"
            "'REPORTING','FINALIZING',"
            "'COMPLETED','COMPLETED_WITH_WARNINGS','FAILED',"
            "'CANCEL_REQUESTED','CANCELLING','CANCELLED'))",
        ],
    },
    {
        "id": "012_dts_issue_schema_v2",
        "desc": "dts_issue 表适配根因分析结果：case_id 替代 task_run_id/task_id，新增 responsibility，删除 access_id/fp_type/FK",
        "sql": [
            "ALTER TABLE dts_issue DROP FOREIGN KEY fk_dts_trun",
            "ALTER TABLE dts_issue DROP INDEX idx_dts_task",
            "ALTER TABLE dts_issue DROP COLUMN task_run_id",
            "ALTER TABLE dts_issue DROP COLUMN access_id",
            "ALTER TABLE dts_issue DROP COLUMN fp_type",
            "ALTER TABLE dts_issue ADD COLUMN case_id VARCHAR(64) NOT NULL DEFAULT '' AFTER evaluation_id",
            "ALTER TABLE dts_issue ADD COLUMN responsibility VARCHAR(16) AFTER status",
            "ALTER TABLE dts_issue ADD INDEX idx_dts_case (case_id)",
        ],
    },
    {
        "id": "013_dts_issue_add_task_id",
        "desc": "dts_issue 表新增 task_id 字段（原始数据任务 ID，用于按任务查询问题单）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN task_id VARCHAR(128) NOT NULL DEFAULT '' AFTER evaluation_id",
            "ALTER TABLE dts_issue ADD INDEX idx_dts_task_id (task_id)",
        ],
    },
    {
        "id": "014_dts_issue_add_vuln_type",
        "desc": "dts_issue 表新增 vuln_title 字段（漏洞标题，列表展示用）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN vuln_title VARCHAR(512) NOT NULL DEFAULT '' AFTER case_id",
        ],
    },
    {
        "id": "015_dts_issue_rename_vuln_type_to_vuln_title",
        "desc": "将 dts_issue.vuln_type 列改名为 vuln_title（修正 migration 014 旧版加的列名）",
        "sql": [
            "ALTER TABLE dts_issue CHANGE COLUMN vuln_type vuln_title VARCHAR(512) NOT NULL DEFAULT ''",
        ],
    },
    {
        "id": "016_dts_issue_backfill_vuln_title",
        "desc": "从 breakpoint_desc 中回填已有问题单的 vuln_title（提取'漏洞标题: XXX'或'漏洞类型: XXX'文本）",
        "sql": [
            "UPDATE dts_issue SET vuln_title = TRIM(SUBSTRING_INDEX("
            "  SUBSTRING_INDEX(breakpoint_desc, '漏洞标题:', -1), ' |', 1"
            ")) WHERE vuln_title = '' AND breakpoint_desc LIKE '%漏洞标题:%'",
            "UPDATE dts_issue SET vuln_title = TRIM(SUBSTRING_INDEX("
            "  SUBSTRING_INDEX(breakpoint_desc, '漏洞类型:', -1), ' |', 1"
            ")) WHERE vuln_title = '' AND breakpoint_desc LIKE '%漏洞类型:%'",
        ],
    },
    {
        "id": "017_cause_code_h",
        "desc": "dts_issue + knowledge_access_detail 的 cause_code CHECK 增加 H（L8 其他原因）",
        # 注意：MySQL 不支持 ALTER TABLE ... DROP CHECK IF EXISTS（报 1064 语法错误），
        # 只能用 DROP CHECK。删不存在的约束会报 3821 "... is not found"，
        # 命中 _IDEMPOTENT_KEYWORDS 的 "is not found" 被当幂等跳过，故安全。
        # 约束名是建表时匿名 CHECK 由 MySQL 按出现顺序自动生成的
        # （knowledge_access_detail: chk_1=source_system, chk_2=effect_label,
        #   chk_3=cause_code），不是手写名，改错会删掉无关约束。
        "sql": [
            "ALTER TABLE dts_issue DROP CHECK dts_issue_chk_2",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_chk_2 "
            "CHECK (cause_code IN ('A','B','C','D','E','F','G','H'))",
            "ALTER TABLE knowledge_access_detail DROP CHECK knowledge_access_detail_chk_3",
            "ALTER TABLE knowledge_access_detail ADD CONSTRAINT knowledge_access_detail_chk_3 "
            "CHECK (cause_code IS NULL OR cause_code IN ('A','B','C','D','E','F','G','H'))",
        ],
    },
    {
        "id": "018_dts_issue_add_analysis_data_path",
        "desc": "dts_issue 表新增 analysis_data_path 字段（完整根因分析数据文件路径）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN analysis_data_path VARCHAR(256) AFTER solution",
        ],
    },
    {
        "id": "019_dts_issue_add_replay_data",
        "desc": "dts_issue 表新增 replay_data 字段（回归验证提交的完整数据 JSON）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN replay_data TEXT AFTER replay_result",
        ],
    },
    {
        "id": "020_dts_issue_status_simplify",
        "desc": "dts_issue 状态精简为 open/passed/failed，移除 improving/confirmed/closing/not_issue",
        # 同 017：DROP CHECK 不支持 IF EXISTS（见该处注释）。
        "sql": [
            "ALTER TABLE dts_issue DROP CHECK dts_issue_chk_3",
            "ALTER TABLE dts_issue DROP CHECK dts_issue_status_chk",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_status_chk CHECK (status IN ('open','passed','failed'))",
            "UPDATE dts_issue SET status='open' WHERE status IN ('unlocated','improving','confirmed','closing','not_issue')",
        ],
    },
    {
        "id": "021_dts_issue_responsibility_widen",
        "desc": "dts_issue.responsibility VARCHAR(16)→VARCHAR(32)，容纳逗号分隔多值如 'agent,knowledge_base'(23 字符)",
        "sql": [
            "ALTER TABLE dts_issue MODIFY COLUMN responsibility VARCHAR(32)",
        ],
    },
    {
        "id": "022_dts_issue_hypotheses",
        "desc": "dts_issue 新增 hypotheses + label_quality 列（多假设根因分析）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN hypotheses TEXT AFTER solution",
            "ALTER TABLE dts_issue ADD COLUMN label_quality TEXT AFTER hypotheses",
        ],
    },
    {
        "id": "023_dts_issue_responsibility_widen_64",
        "desc": "dts_issue.responsibility VARCHAR(32)→VARCHAR(64)，容纳四值逗号分隔 'agent,knowledge,external_data_source,eval_process'(41 字符)",
        "sql": [
            "ALTER TABLE dts_issue MODIFY COLUMN responsibility VARCHAR(64)",
        ],
    },
    {
        "id": "024_dts_issue_hypothesis_confirmations",
        "desc": "dts_issue 表新增 hypothesis_confirmations 字段（JSON，存每个假设的人工确认状态——是根因/非根因）",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN hypothesis_confirmations TEXT",
        ],
    },
    {
        "id": "025_cause_code_extend_a_k",
        "desc": "dts_issue + knowledge_access_detail 的 cause_code CHECK 扩展到 A-K（新增 I/J/K：调用链中断/模型幻觉/验证否定真漏洞）",
        "sql": [
            "ALTER TABLE dts_issue DROP CHECK dts_issue_chk_2",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_chk_2 "
            "CHECK (cause_code IN ('A','B','C','D','E','F','G','H','I','J','K'))",
            "ALTER TABLE knowledge_access_detail DROP CHECK knowledge_access_detail_chk_2",
            "ALTER TABLE knowledge_access_detail ADD CONSTRAINT knowledge_access_detail_chk_2 "
            "CHECK (cause_code IS NULL OR cause_code IN ('A','B','C','D','E','F','G','H','I','J','K'))",
        ],
    },
    {
        "id": "026_project_task_summary",
        "desc": "项目/任务漏洞统计汇总表 + case 明细快照表（定时采集写入）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS project_task_summary ("
            "  project_id VARCHAR(64) NOT NULL,"
            "  task_id VARCHAR(64) NOT NULL,"
            "  project_name VARCHAR(256) NOT NULL DEFAULT '',"
            "  task_name VARCHAR(256) NOT NULL DEFAULT '',"
            "  project_owner VARCHAR(128) NOT NULL DEFAULT '',"
            "  vuln_total INT NOT NULL DEFAULT 0,"
            "  unconfirmed_count INT NOT NULL DEFAULT 0,"
            "  confirmed_vulnerable INT NOT NULL DEFAULT 0,"
            "  confirmed_not_vulnerable INT NOT NULL DEFAULT 0,"
            "  confirmed_fp INT NOT NULL DEFAULT 0,"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  PRIMARY KEY (project_id, task_id)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS vuln_case_snapshot ("
            "  case_id VARCHAR(64) NOT NULL,"
            "  project_id VARCHAR(64) NOT NULL,"
            "  task_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  title VARCHAR(512) NOT NULL DEFAULT '',"
            "  confirmation_status VARCHAR(32) NOT NULL DEFAULT '',"
            "  false_positive_group VARCHAR(32) NOT NULL DEFAULT '',"
            "  human_confirmation_summary TEXT,"
            "  snapshot_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  PRIMARY KEY (case_id, project_id, snapshot_at)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "027_project_task_summary_extend",
        "desc": "project_task_summary 增加 task_type/agent_type/时间字段",
        "sql": [
            "ALTER TABLE project_task_summary ADD COLUMN task_type VARCHAR(64) NOT NULL DEFAULT '' AFTER project_owner",
            "ALTER TABLE project_task_summary ADD COLUMN agent_type VARCHAR(64) NOT NULL DEFAULT '' AFTER task_type",
            "ALTER TABLE project_task_summary ADD COLUMN task_created_at VARCHAR(40) NOT NULL DEFAULT '' AFTER agent_type",
            "ALTER TABLE project_task_summary ADD COLUMN task_updated_at VARCHAR(40) NOT NULL DEFAULT '' AFTER task_created_at",
            "ALTER TABLE project_task_summary ADD COLUMN task_started_at VARCHAR(40) NOT NULL DEFAULT '' AFTER task_updated_at",
            "ALTER TABLE project_task_summary ADD COLUMN task_finished_at VARCHAR(40) NOT NULL DEFAULT '' AFTER task_started_at",
        ],
    },
    {
        "id": "028_evaluation_task_id",
        "desc": "evaluation 表增加 task_id（保存该评测评测的平台任务 ID）",
        "sql": [
            "ALTER TABLE evaluation ADD COLUMN task_id VARCHAR(64) NOT NULL DEFAULT '' AFTER benchmark_set_id",
        ],
    },
    {
        "id": "029_project_task_summary_analyzing",
        "desc": "project_task_summary 增加 analyzing_count（待人工确认漏洞数）",
        "sql": [
            "ALTER TABLE project_task_summary ADD COLUMN analyzing_count INT NOT NULL DEFAULT 0 AFTER confirmed_not_vulnerable",
        ],
    },
    {
        "id": "030_dts_issue_replay_result_widen",
        "desc": "dts_issue.replay_result VARCHAR(16)→VARCHAR(32)，容纳 false_positive_resolved(24 字符)",
        "sql": [
            "ALTER TABLE dts_issue MODIFY COLUMN replay_result VARCHAR(32)",
        ],
    },
    {
        "id": "031_dts_regression_result",
        "desc": "新增 dts_regression_result 表——保留每次回归验证的全部记录（含回归时间）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS dts_regression_result ("
            "  id BIGINT AUTO_INCREMENT PRIMARY KEY,"
            "  dts_id VARCHAR(32) NOT NULL,"
            "  task_id VARCHAR(128) NOT NULL DEFAULT '',"
            "  case_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  is_vulnerable TINYINT(1) NOT NULL,"
            "  replay_result VARCHAR(32) NOT NULL DEFAULT '',"
            "  status VARCHAR(16) NOT NULL DEFAULT '',"
            "  message VARCHAR(512) NOT NULL DEFAULT '',"
            "  vuln_title VARCHAR(512) NOT NULL DEFAULT '',"
            "  replay_data MEDIUMTEXT,"
            "  submitted_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  INDEX idx_dts_reg_dts (dts_id, submitted_at),"
            "  INDEX idx_dts_reg_task (task_id)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "032_dts_regression_match_method",
        "desc": "dts_regression_result 新增 match_method（记录问题单通过 dts_id / case_id / llm 哪种方式匹配上）",
        "sql": [
            "ALTER TABLE dts_regression_result ADD COLUMN match_method VARCHAR(16) NOT NULL DEFAULT '' AFTER case_id",
        ],
    },
    {
        "id": "033_dts_issue_unique_eval_case",
        "desc": "dts_issue 加唯一索引 (evaluation_id, case_id)——UPSERT 按 eval+case 去重，重跑不丢回归数据",
        "sql": [
            "ALTER TABLE dts_issue DROP INDEX idx_dts_case",
            "ALTER TABLE dts_issue ADD UNIQUE INDEX uk_dts_eval_case (evaluation_id, case_id)",
        ],
    },
    {
        "id": "034_dts_issue_session_chains_snapshot",
        "desc": "dts_issue 新增 session_chains 快照——问题单生成时固化 session 调用链，避免重跑/清理导致页面链丢失",
        "sql": [
            "ALTER TABLE dts_issue ADD COLUMN session_chains MEDIUMTEXT AFTER analysis_data_path",
        ],
    },
    {
        "id": "035_notify_owner_config",
        "desc": "创建 notify_owner_config 表——agent / 责任方 → 负责人 + WeLink 目标映射",
        "sql": [
            "CREATE TABLE IF NOT EXISTS notify_owner_config ("
            "  owner_key VARCHAR(64) PRIMARY KEY,"
            "  owner_kind VARCHAR(16) NOT NULL DEFAULT 'agent',"
            "  display_name VARCHAR(64) NOT NULL DEFAULT '',"
            "  owner_name VARCHAR(128) NOT NULL DEFAULT '',"
            "  target_type VARCHAR(16) NOT NULL DEFAULT 'user',"
            "  target_id VARCHAR(128) NOT NULL DEFAULT '',"
            "  enabled TINYINT(1) NOT NULL DEFAULT 0,"
            "  _version INT NOT NULL DEFAULT 1,"
            "  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "INSERT IGNORE INTO notify_owner_config "
            "(owner_key, owner_kind, display_name, enabled) VALUES"
            " ('agent:turing','agent','挖掘Agent(Turing)',0),"
            " ('agent:argo','agent','挖掘Agent(Argo)',0),"
            " ('agent:secmate','agent','挖掘Agent(SecMate)',0),"
            " ('agent:dataflow','agent','挖掘Agent(Dataflow)',0),"
            " ('agent:cvuln_verify','agent','验证Agent(CVulnVerify)',0),"
            " ('agent:webvuln_verify','agent','验证Agent(WebVulnVerify)',0),"
            " ('resp:knowledge','responsibility','知识库',0),"
            " ('resp:external_data_source','responsibility','外部数据源',0),"
            " ('resp:eval_process','responsibility','评测流程',0)",
        ],
    },
    {
        "id": "036_notification_log",
        "desc": "创建 notification_log 表——记录每个 owner 的日报发送窗口与结果",
        "sql": [
            "CREATE TABLE IF NOT EXISTS notification_log ("
            "  id BIGINT AUTO_INCREMENT PRIMARY KEY,"
            "  owner_key VARCHAR(64) NOT NULL,"
            "  channel VARCHAR(16) NOT NULL DEFAULT 'welink',"
            "  recipient VARCHAR(256) NOT NULL DEFAULT '',"
            "  window_start DATETIME(3) NOT NULL,"
            "  window_end DATETIME(3) NOT NULL,"
            "  content_hash VARCHAR(64) NOT NULL DEFAULT '',"
            "  status VARCHAR(16) NOT NULL DEFAULT 'sent',"
            "  error TEXT,"
            "  sent_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  INDEX idx_notify_owner (owner_key, channel, sent_at),"
            "  INDEX idx_notify_window (window_end)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "037_evaluation_created_at_index",
        "desc": "evaluation.created_at 加索引——评测列表 ORDER BY created_at DESC 分页避免全表 filesort",
        "sql": [
            "ALTER TABLE evaluation ADD INDEX idx_eval_created (created_at)",
        ],
    },
    {
        "id": "038_evaluation_summary",
        "desc": "评测汇总索引表——FINALIZE 写入 recall_precision/agent_outcomes/断点分布，"
                "首页看板不再逐个读大报告文件",
        "sql": [
            "CREATE TABLE IF NOT EXISTS evaluation_summary ("
            "  evaluation_id VARCHAR(64) PRIMARY KEY,"
            "  eval_mode VARCHAR(16) NOT NULL DEFAULT '',"
            "  tp_count INT NOT NULL DEFAULT 0,"
            "  fp_count INT NOT NULL DEFAULT 0,"
            "  fn_count INT NOT NULL DEFAULT 0,"
            "  tn_count INT NOT NULL DEFAULT 0,"
            "  recall_rate DOUBLE NULL,"
            "  precision_rate DOUBLE NULL,"
            "  fpr_rate DOUBLE NULL,"
            "  agent_outcomes JSON NULL,"
            "  breakpoint_distribution JSON NULL,"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
            "    ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "039_dts_issue_created_at_index",
        "desc": "dts_issue.created_at 加索引——问题单列表 ORDER BY created_at DESC 分页避免全表 filesort",
        "sql": [
            "ALTER TABLE dts_issue ADD INDEX idx_dts_created (created_at)",
        ],
    },
    {
        "id": "040_ui_query_indexes",
        "desc": "补齐界面查询缺失索引：评测按状态/任务查询、问题单按 case/eval+时间/"
                "状态+时间/case_type+时间/cause_code 查询",
        "sql": [
            # 首页看板已完成评测筛选、状态计数、启动续跑/看门狗
            "ALTER TABLE evaluation ADD INDEX idx_eval_status (evaluation_status)",
            # /api/v2/report/summary 关联评测：覆盖索引，避免回表读 error_message 等大字段
            # SELECT task_id,evaluation_id,evaluation_status,created_at
            # WHERE task_id != '' AND evaluation_status != 'CANCELLED'
            "ALTER TABLE evaluation ADD INDEX idx_eval_task_cover "
            "(task_id, evaluation_status, evaluation_id, created_at)",
            # /api/v2/dts/by-case：WHERE case_id = ?（uk_dts_eval_case 左前缀是 eval，覆盖不到）
            "ALTER TABLE dts_issue ADD INDEX idx_dts_case_id (case_id)",
            # 评测详情拉该评测全部问题单：WHERE evaluation_id=? ORDER BY created_at DESC
            "ALTER TABLE dts_issue ADD INDEX idx_dts_eval_created (evaluation_id, created_at)",
            # 问题单列表按状态过滤 + 按创建时间排序
            "ALTER TABLE dts_issue ADD INDEX idx_dts_status_created (status, created_at)",
            # 问题单列表按类型过滤 + 按创建时间排序
            "ALTER TABLE dts_issue ADD INDEX idx_dts_case_created (case_type, created_at)",
            # 看板/列表按成因过滤与 GROUP BY cause_code
            "ALTER TABLE dts_issue ADD INDEX idx_dts_cause (cause_code)",
        ],
    },
    {
        "id": "041_drop_redundant_dts_indexes",
        "desc": "删除被复合索引覆盖的冗余单列索引：idx_dts_eval(evaluation_id) 被 "
                "idx_dts_eval_created 覆盖，idx_dts_status(status) 被 idx_dts_status_created 覆盖",
        "sql": [
            "ALTER TABLE dts_issue DROP INDEX idx_dts_eval",
            "ALTER TABLE dts_issue DROP INDEX idx_dts_status",
        ],
    },
    {
        "id": "042_notification_log_owner_key",
        "desc": "notification_log.agent_type 改为 owner_key——日报 owner 从 agent 扩展为 "
                "agent/责任方；旧行补 agent: 前缀",
        "sql": [
            "ALTER TABLE notification_log CHANGE COLUMN agent_type "
            "owner_key VARCHAR(64) NOT NULL",
            "UPDATE notification_log SET owner_key=CONCAT('agent:', owner_key) "
            "WHERE owner_key NOT LIKE '%:%'",
            "ALTER TABLE notification_log DROP INDEX idx_notify_agent",
            "ALTER TABLE notification_log ADD INDEX idx_notify_owner "
            "(owner_key, channel, sent_at)",
        ],
    },
    {
        "id": "043_drop_notify_token",
        "desc": "删除离线脚本用的 system_config.notify_token（日报改为 eval 服务端发送）",
        "sql": [
            "DELETE FROM system_config WHERE config_key='notify_token'",
        ],
    },
    {
        "id": "044_notify_calendar",
        "desc": "创建 notify_calendar 表——节假日/调休日期按行存储，"
                "避免 system_config.config_value 512 字符上限",
        "sql": [
            "CREATE TABLE IF NOT EXISTS notify_calendar ("
            "  calendar_date DATE PRIMARY KEY,"
            "  day_type VARCHAR(16) NOT NULL,"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
            "    ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "DELETE FROM system_config "
            "WHERE config_key IN ('notify_holidays','notify_workdays')",
        ],
    },
    {
        "id": "045_combine_responsibility_owners",
        "desc": "知识库/外部数据源/评测流程合并为单一责任方 resp:other，"
                "沿用知识库负责人的接收配置",
        "sql": [
            "INSERT IGNORE INTO notify_owner_config "
            "(owner_key, owner_kind, display_name, enabled) VALUES "
            "('resp:other','responsibility','其他责任（知识库/外部数据源/评测流程）',0)",
            "UPDATE notify_owner_config o "
            "JOIN notify_owner_config k ON k.owner_key='resp:knowledge' "
            "SET o.owner_name=k.owner_name, o.target_type=k.target_type, "
            "    o.target_id=k.target_id, o.enabled=k.enabled "
            "WHERE o.owner_key='resp:other' "
            "  AND (o.owner_name='' OR o.target_id='')",
            "DELETE FROM notify_owner_config WHERE owner_key IN "
            "('resp:knowledge','resp:external_data_source','resp:eval_process')",
        ],
    },
    {
        "id": "046_evaluation_start_failure",
        "desc": "创建 evaluation_start_failure 表——记录 create() 失败的启动尝试，"
                "供平台任务详情页在「未评测」行展示失败信息",
        "sql": [
            "CREATE TABLE IF NOT EXISTS evaluation_start_failure ("
            "  project_id VARCHAR(64) NOT NULL,"
            "  task_id VARCHAR(64) NOT NULL,"
            "  attempt_count INT NOT NULL DEFAULT 0,"
            "  last_evaluation_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  last_error TEXT NOT NULL,"
            "  last_failed_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
            "    ON UPDATE CURRENT_TIMESTAMP(3),"
            "  PRIMARY KEY (project_id, task_id)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        ],
    },
    {
        "id": "047_project_task_summary_confirm_rate",
        "desc": "project_task_summary 增加 confirm_rate 生成列"
                "（确认漏洞 / 漏洞总数），供报表展示与排序",
        "sql": [
            "ALTER TABLE project_task_summary "
            "ADD COLUMN confirm_rate DECIMAL(8,4) GENERATED ALWAYS AS ("
            "CASE WHEN vuln_total > 0 "
            "THEN confirmed_vulnerable / vuln_total ELSE NULL END) STORED",
        ],
    },
    {
        "id": "048_project_task_summary_confirm_rate_all",
        "desc": "confirm_rate 口径改为人工已确认（漏洞+非漏洞+误报）/ 漏洞总数",
        "sql": [
            "ALTER TABLE project_task_summary MODIFY COLUMN confirm_rate "
            "DECIMAL(8,4) GENERATED ALWAYS AS (CASE WHEN vuln_total > 0 "
            "THEN (confirmed_vulnerable + confirmed_not_vulnerable + confirmed_fp)"
            " / vuln_total ELSE NULL END) STORED",
        ],
    },
    {
        "id": "049_evaluation_summary_annotation_baseline",
        "desc": "evaluation_summary 增加 project_id/task_id 与基线标注计数"
                "（评测完成时该任务的人工确认计数），供「评测后标注变化」检测",
        "sql": [
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN project_id VARCHAR(64) NOT NULL DEFAULT '' AFTER eval_mode",
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN task_id VARCHAR(64) NOT NULL DEFAULT '' AFTER project_id",
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN baseline_vuln_total INT NULL AFTER task_id",
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN baseline_confirmed_vulnerable INT NULL "
            "AFTER baseline_vuln_total",
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN baseline_confirmed_fp INT NULL "
            "AFTER baseline_confirmed_vulnerable",
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN baseline_confirmed_not_vulnerable INT NULL "
            "AFTER baseline_confirmed_fp",
            "ALTER TABLE evaluation_summary ADD INDEX idx_es_task (task_id)",
        ],
    },
    {
        "id": "050_system_config_value_text",
        "desc": "system_config.config_value 扩容到 TEXT——auto_eval_last_run 等"
                "运行记录 JSON（含逐任务跳过原因）超 VARCHAR(512)，"
                "写入 1406 Data too long 导致运行记录无法固化",
        "sql": [
            "ALTER TABLE system_config "
            "MODIFY COLUMN config_value TEXT NOT NULL",
        ],
    },
    {
        "id": "051_dts_issue_status_unattributable",
        "desc": "dts_issue 状态新增 unattributable（无法归因：全部线索被人工"
                "否定且标注信息不全——补标注后重新分析，标注方补充信息后"
                "重新开启）",
        "sql": [
            "ALTER TABLE dts_issue DROP CHECK dts_issue_status_chk",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_status_chk "
            "CHECK (status IN ('open','passed','failed','unattributable'))",
        ],
    },
    {
        "id": "052_dts_issue_no_regression_close",
        "desc": "dts_issue 状态新增 no_regression（无回归关单：不经回归验证"
                "直接关闭），新增 close_reason 列（关单原因，无回归关单必填）",
        "sql": [
            "ALTER TABLE dts_issue DROP CHECK dts_issue_status_chk",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_status_chk "
            "CHECK (status IN "
            "('open','passed','failed','unattributable','no_regression'))",
            "ALTER TABLE dts_issue ADD COLUMN close_reason TEXT NULL",
        ],
    },
    {
        "id": "053_close_reason_preset_rename",
        "desc": "无回归关单预设原因文案统一：「由项目经理补充相关业务知识」"
                "→「需要项目经理去知识库上传相关业务知识」（存量关单原因"
                "同步更新，含带括号说明的历史变体）",
        "sql": [
            "UPDATE dts_issue SET close_reason='需要项目经理去知识库上传"
            "相关业务知识' WHERE close_reason IN ("
            "'由项目经理补充相关业务知识',"
            "'由项目经理补充相关业务知识（补齐后 agent 检索自然规避）')",
        ],
    },
    {
        "id": "054_dts_issue_adjudication",
        "desc": "dts_issue 增加 adjudication（冲突裁决结论：agent_should_have_"
                "queried 该查没查 / knowledge_wrong 知识有误 / knowledge_missing "
                "知识缺失 / vuln_stands 漏洞成立）——冲突裁决单关闭时必填，"
                "防止「单上写须裁决却被直接关掉」跳过裁决流程",
        "sql": [
            "ALTER TABLE dts_issue "
            "ADD COLUMN adjudication VARCHAR(32) NULL AFTER close_reason",
        ],
    },
    {
        "id": "055_project_task_summary_department",
        "desc": "project_task_summary 增加 department_name（项目所属组织/"
                "部门，来自平台项目接口）——评测列表与平台任务详情展示"
                "项目归属组织；存量行随下一轮采集回填",
        "sql": [
            "ALTER TABLE project_task_summary "
            "ADD COLUMN department_name VARCHAR(128) NOT NULL DEFAULT '' "
            "AFTER project_name",
        ],
    },
    {
        "id": "056_org_department_tree",
        "desc": "新增 org_department（平台部门树：id/parent_id/name/path/"
                "depth，采集轮登录 auth 服务同步）+ project_task_summary."
                "department_id（项目所属部门 ID，用于关联部门树路径）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS org_department ("
            " id INT PRIMARY KEY,"
            " parent_id INT NULL,"
            " name VARCHAR(255) NOT NULL DEFAULT '',"
            " path VARCHAR(1024) NOT NULL DEFAULT '',"
            " depth INT NOT NULL DEFAULT 0,"
            " description VARCHAR(255) NOT NULL DEFAULT '',"
            " updated_at DATETIME(3) NOT NULL "
            "   DEFAULT CURRENT_TIMESTAMP(3) "
            "   ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "ALTER TABLE project_task_summary "
            "ADD COLUMN department_id INT NULL AFTER department_name",
        ],
    },
    {
        "id": "057_annotation_change_detection",
        "desc": "人工标注变化检测：evaluation_summary 增加 baseline_annotations"
                "（评测 INGESTING 实际使用的逐 case 标注快照）；新增 "
                "project_case_watermark（项目级 case 最后更新时间水位线）；"
                "dts_issue 状态新增 invalid（标注翻转后旧单失效）+ "
                "invalid_reason/invalidated_at",
        "sql": [
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN baseline_annotations JSON NULL "
            "AFTER baseline_confirmed_not_vulnerable",
            "CREATE TABLE IF NOT EXISTS project_case_watermark ("
            "  project_id VARCHAR(64) PRIMARY KEY,"
            "  case_updated_at DATETIME(3) NULL,"
            "  checked_at DATETIME(3) NOT NULL "
            "    DEFAULT CURRENT_TIMESTAMP(3) "
            "    ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "ALTER TABLE dts_issue DROP CHECK dts_issue_status_chk",
            "ALTER TABLE dts_issue ADD CONSTRAINT dts_issue_status_chk "
            "CHECK (status IN "
            "('open','passed','failed','unattributable','no_regression','invalid'))",
            "ALTER TABLE dts_issue ADD COLUMN invalid_reason TEXT NULL "
            "AFTER adjudication",
            "ALTER TABLE dts_issue ADD COLUMN invalidated_at DATETIME(3) NULL "
            "AFTER invalid_reason",
        ],
    },
    {
        "id": "058_project_task_summary_task_created_by",
        "desc": "project_task_summary 增加 task_created_by（平台任务创建人；"
                "project_owner 是项目创建人，两者不同）",
        "sql": [
            "ALTER TABLE project_task_summary "
            "ADD COLUMN task_created_by VARCHAR(128) NOT NULL DEFAULT '' "
            "AFTER project_owner",
        ],
    },
    {
        "id": "059_report_snapshot",
        "desc": "日报/周报/月报快照表：按环境+周期固化报告正文与结构化指标，"
                "供报表看板按周期查询（固定数据，不随之后数据变化）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS report_snapshot ("
            "  id BIGINT AUTO_INCREMENT PRIMARY KEY,"
            "  env_name VARCHAR(32) NOT NULL DEFAULT '',"
            "  period_type VARCHAR(16) NOT NULL,"
            "  period_key VARCHAR(32) NOT NULL,"
            "  window_start DATETIME NOT NULL,"
            "  window_end DATETIME NOT NULL,"
            "  leader_text MEDIUMTEXT NOT NULL,"
            "  payload JSON NULL,"
            "  generated_at DATETIME(3) NOT NULL "
            "    DEFAULT CURRENT_TIMESTAMP(3),"
            "  UNIQUE KEY uk_report_snapshot "
            "    (env_name, period_type, period_key),"
            "  KEY idx_report_snapshot_type (period_type, period_key)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        ],
    },
    {
        "id": "060_evaluation_summary_annotation_stats",
        "desc": "evaluation_summary 增加 annotation_stats JSON：人工确认误报的"
                "标注完整度（总数/填了具体原因/仅下拉/缺失率/按原因分布），"
                "供首页「人工确认分析」聚合",
        "sql": [
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN annotation_stats JSON NULL AFTER breakpoint_distribution",
        ],
    },
    {
        "id": "061_vuln_element_card",
        "desc": "新增 vuln_element_card：漏洞五要素卡片缓存"
                "（位置/入口/根因/触发/后果），按输入文本哈希复用，"
                "供 case 匹配与 DTS 回归一致性判定共享",
        "sql": [
            "CREATE TABLE IF NOT EXISTS vuln_element_card ("
            "  cache_key CHAR(64) PRIMARY KEY,"
            "  title VARCHAR(512) NOT NULL DEFAULT '',"
            "  location TEXT,"
            "  entry TEXT,"
            "  root_cause TEXT,"
            "  `trigger` TEXT,"
            "  impact TEXT,"
            "  prompt_version VARCHAR(16) NOT NULL DEFAULT '',"
            "  model VARCHAR(128) NOT NULL DEFAULT '',"
            "  created_at DATETIME(3) NOT NULL"
            "    DEFAULT CURRENT_TIMESTAMP(3),"
            "  updated_at DATETIME(3) NOT NULL"
            "    DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        ],
    },
    {
        "id": "062_vuln_card_binding",
        "desc": "新增 vuln_card_binding：漏洞实体（baseline_case/raw_case/"
                "dts_issue/submission）到五要素卡片的稳定映射，"
                "记录 source_hash 用于源文本变化时重新生成",
        "sql": [
            "CREATE TABLE IF NOT EXISTS vuln_card_binding ("
            "  entity_kind VARCHAR(32) NOT NULL,"
            "  entity_id VARCHAR(128) NOT NULL,"
            "  source_hash CHAR(64) NOT NULL DEFAULT '',"
            "  card_key CHAR(64) NOT NULL,"
            "  prompt_version VARCHAR(16) NOT NULL DEFAULT '',"
            "  updated_at DATETIME(3) NOT NULL"
            "    DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),"
            "  PRIMARY KEY (entity_kind, entity_id),"
            "  KEY idx_vuln_card_binding_card (card_key)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        ],
    },
    {
        "id": "063_his_snapshot",
        "desc": "新增 HIS 源快照表：拉取批次、项目、任务统计、漏洞 case 列表"
                "（按项目整体替换，仅保留最新一代；region 区分绿/黄区）",
        "sql": [
            "CREATE TABLE IF NOT EXISTS his_pull_batch ("
            "  batch_id VARCHAR(64) PRIMARY KEY,"
            "  region VARCHAR(16) NOT NULL DEFAULT '',"
            "  status VARCHAR(16) NOT NULL DEFAULT 'running',"
            "  started_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  finished_at DATETIME(3) NULL,"
            "  project_total INT NOT NULL DEFAULT 0,"
            "  project_ok INT NOT NULL DEFAULT 0,"
            "  project_failed INT NOT NULL DEFAULT 0,"
            "  task_total INT NOT NULL DEFAULT 0,"
            "  case_total INT NOT NULL DEFAULT 0,"
            "  failed_projects JSON NULL,"
            "  message TEXT NULL,"
            "  KEY idx_his_pull_batch_started (started_at)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE IF NOT EXISTS his_project ("
            "  project_id VARCHAR(64) PRIMARY KEY,"
            "  name VARCHAR(512) NOT NULL DEFAULT '',"
            "  batch_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  pulled_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE IF NOT EXISTS his_task_summary ("
            "  task_id VARCHAR(128) PRIMARY KEY,"
            "  project_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  project_name VARCHAR(512) NOT NULL DEFAULT '',"
            "  name VARCHAR(512) NOT NULL DEFAULT '',"
            "  region VARCHAR(16) NOT NULL DEFAULT '',"
            "  task_type VARCHAR(64) NOT NULL DEFAULT '',"
            "  display_status VARCHAR(32) NOT NULL DEFAULT '',"
            "  created_at VARCHAR(32) NOT NULL DEFAULT '',"
            "  started_at VARCHAR(32) NOT NULL DEFAULT '',"
            "  finished_at VARCHAR(32) NOT NULL DEFAULT '',"
            "  created_by VARCHAR(64) NOT NULL DEFAULT '',"
            "  source_paths JSON NULL,"
            "  vuln_total INT NOT NULL DEFAULT 0,"
            "  unconfirmed_count INT NOT NULL DEFAULT 0,"
            "  confirmed_vulnerable INT NOT NULL DEFAULT 0,"
            "  confirmed_not_vulnerable INT NOT NULL DEFAULT 0,"
            "  confirmed_fp INT NOT NULL DEFAULT 0,"
            "  confirm_rate DECIMAL(6,4) NOT NULL DEFAULT 0,"
            "  batch_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  pulled_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  KEY idx_his_task_project (project_id),"
            "  KEY idx_his_task_region (region),"
            "  KEY idx_his_task_status (display_status),"
            "  KEY idx_his_task_finished (finished_at)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE IF NOT EXISTS his_case ("
            "  case_id VARCHAR(128) PRIMARY KEY,"
            "  global_vuln_id VARCHAR(128) NOT NULL DEFAULT '',"
            "  project_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  source_task_id VARCHAR(128) NOT NULL DEFAULT '',"
            "  title VARCHAR(1024) NOT NULL DEFAULT '',"
            "  summary TEXT NULL,"
            "  engine_result VARCHAR(32) NOT NULL DEFAULT '',"
            "  tool_severity VARCHAR(16) NOT NULL DEFAULT '',"
            "  current_stage VARCHAR(32) NOT NULL DEFAULT '',"
            "  current_status VARCHAR(32) NOT NULL DEFAULT '',"
            "  validation_result VARCHAR(32) NOT NULL DEFAULT '',"
            "  human_confirmation JSON NULL,"
            "  false_positive_group VARCHAR(32) NOT NULL DEFAULT '',"
            "  false_positive_reason VARCHAR(255) NOT NULL DEFAULT '',"
            "  updated_at VARCHAR(32) NOT NULL DEFAULT '',"
            "  batch_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  pulled_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  KEY idx_his_case_task (source_task_id),"
            "  KEY idx_his_case_project (project_id)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        ],
    },
    {
        "id": "064_his_multitenant",
        "desc": "HIS 源支持多租户：his_project/his_task_summary 增加 tenant_id/name，"
                "his_case 增加 tenant_id，his_pull_batch 增加租户统计",
        "sql": [
            "ALTER TABLE his_project "
            "  ADD COLUMN tenant_id VARCHAR(32) NOT NULL DEFAULT '' AFTER name,"
            "  ADD COLUMN tenant_name VARCHAR(128) NOT NULL DEFAULT '' AFTER tenant_id,"
            "  ADD KEY idx_his_project_tenant (tenant_id)",
            "ALTER TABLE his_task_summary "
            "  ADD COLUMN tenant_id VARCHAR(32) NOT NULL DEFAULT '' AFTER project_name,"
            "  ADD COLUMN tenant_name VARCHAR(128) NOT NULL DEFAULT '' AFTER tenant_id,"
            "  ADD KEY idx_his_task_tenant (tenant_id)",
            "ALTER TABLE his_case "
            "  ADD COLUMN tenant_id VARCHAR(32) NOT NULL DEFAULT '' AFTER project_id,"
            "  ADD KEY idx_his_case_tenant (tenant_id)",
            "ALTER TABLE his_pull_batch "
            "  ADD COLUMN tenant_total INT NOT NULL DEFAULT 0 AFTER region,"
            "  ADD COLUMN tenant_ok INT NOT NULL DEFAULT 0 AFTER tenant_total,"
            "  ADD COLUMN tenant_failed INT NOT NULL DEFAULT 0 AFTER tenant_ok",
        ],
    },
    {
        "id": "065_his_case_detail",
        "desc": "新增 his_case_detail：全量拉取时保存人工确认基线 case 的详情，"
                "测评阶段离线读取，不再依赖 Cookie/租户切换；批次增加详情统计",
        "sql": [
            "CREATE TABLE IF NOT EXISTS his_case_detail ("
            "  case_id VARCHAR(128) PRIMARY KEY,"
            "  project_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  tenant_id VARCHAR(32) NOT NULL DEFAULT '',"
            "  source_task_id VARCHAR(128) NOT NULL DEFAULT '',"
            "  description LONGTEXT NULL,"
            "  locator VARCHAR(2048) NOT NULL DEFAULT '',"
            "  source_file VARCHAR(1024) NOT NULL DEFAULT '',"
            "  source_function VARCHAR(255) NOT NULL DEFAULT '',"
            "  source_line VARCHAR(32) NOT NULL DEFAULT '',"
            "  human_confirmation JSON NULL,"
            "  detail_json LONGTEXT NULL,"
            "  updated_at VARCHAR(32) NOT NULL DEFAULT '',"
            "  batch_id VARCHAR(64) NOT NULL DEFAULT '',"
            "  pulled_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),"
            "  KEY idx_his_detail_task (source_task_id),"
            "  KEY idx_his_detail_project (project_id)"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "ALTER TABLE his_pull_batch "
            "  ADD COLUMN detail_total INT NOT NULL DEFAULT 0 AFTER case_total,"
            "  ADD COLUMN detail_ok INT NOT NULL DEFAULT 0 AFTER detail_total,"
            "  ADD COLUMN detail_failed INT NOT NULL DEFAULT 0 AFTER detail_ok",
        ],
    },
    {
        "id": "066_his_incremental",
        "desc": "HIS 增量：记录项目/任务 updatedTime，批次增加详情跳过数；"
                "详情按 case.updatedTime 判断是否重新拉取",
        "sql": [
            "ALTER TABLE his_project "
            "  ADD COLUMN updated_at VARCHAR(32) NOT NULL DEFAULT '' AFTER tenant_name",
            "ALTER TABLE his_task_summary "
            "  ADD COLUMN updated_at VARCHAR(32) NOT NULL DEFAULT '' AFTER finished_at",
            "ALTER TABLE his_pull_batch "
            "  ADD COLUMN detail_skipped INT NOT NULL DEFAULT 0 AFTER detail_ok",
        ],
    },
    {
        "id": "067_evaluation_summary_knowledge_eval",
        "desc": "evaluation_summary 增加 knowledge_eval JSON：知识记忆使用"
                "评价的 agent 级统计与 LLM 叙述（不含明细，明细在 "
                "lifecycle 报告文件），供首页 agent 级聚合",
        "sql": [
            "ALTER TABLE evaluation_summary "
            "ADD COLUMN knowledge_eval JSON NULL AFTER annotation_stats",
        ],
    },
    {
        "id": "068_dts_regression_is_vulnerable_nullable",
        "desc": "dts_regression_result.is_vulnerable 改为允许 NULL——"
                "三态口径：1=漏洞、0=非漏洞、NULL=人工审核（MANUAL_REVIEW）",
        "sql": [
            "ALTER TABLE dts_regression_result "
            "MODIFY COLUMN is_vulnerable TINYINT(1) NULL",
        ],
    },
]

# 幂等错误关键词：这些错误表示 SQL 已应用过，可安全跳过
_IDEMPOTENT_KEYWORDS = (
    "duplicate", "already exists", "can't drop",
    "unknown constraint", "check that does not exist",
    "duplicate key name", "is not found",
    "unknown column",
)


def run_migrations():
    """启动时执行未应用的 schema 迁移。"""
    try:
        conn = connect(autocommit=False)
        try:
            cur = conn.cursor()
            # 创建迁移跟踪表
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "  migration_id VARCHAR(128) PRIMARY KEY,"
                "  description VARCHAR(256) NOT NULL,"
                "  applied_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"
                ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci")
            conn.commit()
            # 查已应用的迁移
            cur.execute("SELECT migration_id FROM schema_migrations")
            applied = {row[0] for row in cur.fetchall()}
            pending = [m for m in MIGRATIONS if m["id"] not in applied]
            if not pending:
                log("MIGRATE", f"无待执行迁移（已应用 {len(applied)} 条）")
                return
            log("MIGRATE", f"待执行 {len(pending)} 条迁移")
            for m in pending:
                _run_one(cur, conn, m)
        finally:
            conn.close()
    except Exception as e:
        log("MIGRATE", f"迁移机制异常（DB 可能未就绪）: {e}")
        raise


def _run_one(cur, conn, migration: dict):
    """执行单条迁移。在事务中执行，全部 SQL 成功或幂等跳过才提交并标记已应用。

    真实错误回滚事务、不标记已应用，下次启动重试。
    """
    mid = migration["id"]
    desc = migration["desc"]
    real_errors = []
    try:
        for sql in migration["sql"]:
            try:
                cur.execute(sql)
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in _IDEMPOTENT_KEYWORDS):
                    pass  # 幂等：已应用过，跳过
                else:
                    real_errors.append(err)
                    log("MIGRATE", f"[{mid}] SQL 错误: {err}")
        if real_errors:
            conn.rollback()
            log("MIGRATE", f"[{mid}] {desc} — 失败（回滚，{len(real_errors)} 条真实错误，下次重试）")
            return
        # 全部成功或幂等跳过 → 提交 + 标记已应用
        cur.execute(
            "INSERT INTO schema_migrations (migration_id, description) VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE migration_id=migration_id",
            (mid, desc))
        conn.commit()
        log("MIGRATE", f"[{mid}] {desc} — 完成")
    except Exception as e:
        conn.rollback()
        log("MIGRATE", f"[{mid}] {desc} — 异常回滚: {e}")
