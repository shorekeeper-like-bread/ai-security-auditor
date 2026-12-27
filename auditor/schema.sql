CREATE TABLE projects(
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK(source_type IN ('folder','zip','git','sample')),
  source_ref TEXT NOT NULL, root_path TEXT NOT NULL UNIQUE,
  is_workspace INTEGER NOT NULL DEFAULT 0,      -- 1: bản sao do ứng dụng tạo
  offline_only INTEGER NOT NULL DEFAULT 1, allow_tests INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL);
CREATE TABLE scans(
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  mode TEXT NOT NULL CHECK(mode IN ('quick','standard','deep')),
  status TEXT NOT NULL
    CHECK(status IN ('queued','running','done','partial','cancelled','failed')),
  stage INTEGER NOT NULL DEFAULT 0, progress REAL NOT NULL DEFAULT 0,
  score INTEGER, grade TEXT,                    -- chốt lúc quét xong
  counts TEXT NOT NULL DEFAULT '{}', coverage TEXT NOT NULL DEFAULT '{}',
  degraded TEXT NOT NULL DEFAULT '[]', engine_version TEXT NOT NULL,
  provider TEXT, model TEXT, tokens_in INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0, error TEXT,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT);
CREATE INDEX ix_scans_project ON scans(project_id, created_at DESC);
CREATE TABLE scan_events(
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE, seq INTEGER NOT NULL,
  ts TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL,
  PRIMARY KEY(scan_id, seq)) WITHOUT ROWID;
CREATE TABLE files(
  id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path TEXT NOT NULL, raw_path TEXT,            -- path: NFC, dấu /; raw_path: tên thật nếu khác
  lang TEXT, sha256 TEXT, size INTEGER, loc INTEGER,
  status TEXT NOT NULL CHECK(status IN ('parsed','partial','skipped')), skip_reason TEXT,
  UNIQUE(scan_id, path));
CREATE TABLE symbols(
  id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  qualname TEXT NOT NULL, kind TEXT NOT NULL, params TEXT NOT NULL DEFAULT '[]',
  start_line INTEGER NOT NULL, end_line INTEGER NOT NULL);
CREATE INDEX ix_symbols_name ON symbols(scan_id, qualname);
CREATE INDEX ix_symbols_file ON symbols(file_id);
CREATE TABLE call_edges(
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  caller_id INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  callee_id INTEGER REFERENCES symbols(id) ON DELETE CASCADE,
  callee_name TEXT NOT NULL, line INTEGER NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ('exact','likely','ambiguous','external')));
CREATE INDEX ix_edges_caller ON call_edges(caller_id);
CREATE INDEX ix_edges_callee ON call_edges(callee_id);
CREATE TABLE routes(
  id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  symbol_id INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  method TEXT NOT NULL, path TEXT NOT NULL, framework TEXT NOT NULL,
  guards TEXT NOT NULL DEFAULT '[]', writes INTEGER NOT NULL DEFAULT 0);
CREATE INDEX ix_routes_symbol ON routes(symbol_id);      -- thiếu các chỉ mục khóa ngoại này thì phân tích lại dự án lớn mất vài phút
CREATE TABLE findings(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, rule_id TEXT NOT NULL, cwe TEXT NOT NULL, owasp TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
  title_vi TEXT NOT NULL, file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
  symbol_id INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
  route_id INTEGER REFERENCES routes(id) ON DELETE SET NULL,
  detectors TEXT NOT NULL,                      -- ["builtin","semgrep"]
  static_verdict TEXT NOT NULL CHECK(static_verdict IN ('confirmed','undetermined','safe')),
  static_proof TEXT NOT NULL DEFAULT '{}',
  ai_status TEXT NOT NULL DEFAULT 'none'
    CHECK(ai_status IN ('none','ok','rejected','error','skipped')),
  verdict TEXT NOT NULL CHECK(verdict IN ('confirmed','needs_review','false_positive')),
  verdict_source TEXT NOT NULL CHECK(verdict_source IN ('static','ai','static+ai','human')),
  state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','fixed')),
  reason_vi TEXT NOT NULL, impact_vi TEXT, UNIQUE(scan_id, fingerprint));
CREATE INDEX ix_findings_list ON findings(scan_id, verdict, severity);
CREATE INDEX ix_findings_file ON findings(file_id);
CREATE INDEX ix_findings_symbol ON findings(symbol_id);
CREATE INDEX ix_findings_route ON findings(route_id);
CREATE TABLE finding_steps(
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE, ord INTEGER NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('source','propagation','guard','sink')),
  path TEXT NOT NULL, line INTEGER NOT NULL, code TEXT NOT NULL, note_vi TEXT,
  PRIMARY KEY(finding_id, ord)) WITHOUT ROWID;
CREATE TABLE ai_runs(
  id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK(purpose IN ('verify','patch')),
  provider TEXT NOT NULL, model TEXT NOT NULL, host TEXT NOT NULL,
  steps INTEGER NOT NULL, tokens_in INTEGER, tokens_out INTEGER, duration_ms INTEGER,
  status TEXT NOT NULL, gate TEXT NOT NULL DEFAULT '{}',
  sent_slices TEXT NOT NULL DEFAULT '[]',       -- file và dải dòng đã gửi, không chứa mã
  created_at TEXT NOT NULL);
CREATE TABLE ai_cache(key TEXT PRIMARY KEY, response TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE patches(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  origin TEXT NOT NULL CHECK(origin IN ('template','ai')),
  status TEXT NOT NULL CHECK(status IN ('verified','suggestion','applied','rolled_back')),
  edits TEXT NOT NULL, diff TEXT NOT NULL, explanation_vi TEXT NOT NULL,
  test_code TEXT, test_framework TEXT, gate TEXT NOT NULL, recheck TEXT,
  created_at TEXT NOT NULL, applied_at TEXT, rolled_back_at TEXT);
CREATE TABLE patch_files(
  patch_id TEXT NOT NULL REFERENCES patches(id) ON DELETE CASCADE, path TEXT NOT NULL,
  before_sha TEXT NOT NULL, after_sha TEXT NOT NULL, backup_path TEXT,
  encoding TEXT NOT NULL, eol TEXT NOT NULL, PRIMARY KEY(patch_id, path)) WITHOUT ROWID;
CREATE TABLE test_runs(
  id INTEGER PRIMARY KEY, patch_id TEXT NOT NULL REFERENCES patches(id) ON DELETE CASCADE,
  phase TEXT NOT NULL CHECK(phase IN ('before','after')), command TEXT NOT NULL,
  exit_code INTEGER, passed INTEGER, failed INTEGER, failed_ids TEXT NOT NULL DEFAULT '[]',
  duration_ms INTEGER, output_tail TEXT, created_at TEXT NOT NULL);
CREATE TABLE triage(                            -- quyết định của người dùng, sống qua các lần quét
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('confirmed','false_positive','accepted_risk')),
  note TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(project_id, fingerprint)) WITHOUT ROWID;
CREATE TABLE consents(
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE, host TEXT NOT NULL,
  created_at TEXT NOT NULL, PRIMARY KEY(project_id, host)) WITHOUT ROWID;
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE secrets(name TEXT PRIMARY KEY, blob BLOB NOT NULL, hint TEXT NOT NULL) WITHOUT ROWID;
