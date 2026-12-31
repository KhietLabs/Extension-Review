-- SQLite 3.38+ domain model. Source bytes and secret material stay outside.
PRAGMA foreign_keys=ON;
CREATE TABLE snapshot (
 tenant TEXT NOT NULL, run_id TEXT NOT NULL, provider TEXT NOT NULL, namespace TEXT NOT NULL,
 sha256 TEXT NOT NULL CHECK(length(sha256)=64), mapping_rev TEXT NOT NULL, captured_at TEXT NOT NULL,
 cohort_digest TEXT NOT NULL, page_complete INTEGER NOT NULL CHECK(page_complete IN (0,1)),
 PRIMARY KEY(tenant,run_id)
) STRICT;
CREATE TABLE scope (
 tenant TEXT NOT NULL,run_id TEXT NOT NULL,scope_id TEXT NOT NULL,device_ref TEXT NOT NULL,
 browser TEXT NOT NULL,principal_ref TEXT NOT NULL,profile_ref TEXT NOT NULL,observed_at TEXT NOT NULL,
 coverage TEXT NOT NULL CHECK(coverage IN('FULL','PARTIAL','ERROR','UNKNOWN')),cause TEXT,
 PRIMARY KEY(tenant,run_id,scope_id),
 UNIQUE(tenant,run_id,device_ref,browser,principal_ref,profile_ref),
 FOREIGN KEY(tenant,run_id) REFERENCES snapshot(tenant,run_id)
) STRICT;
CREATE TABLE observation (
 tenant TEXT NOT NULL,run_id TEXT NOT NULL,scope_id TEXT NOT NULL,
 extension_id TEXT NOT NULL CHECK(length(extension_id)=32 AND extension_id NOT GLOB '*[^a-p]*'),
 source_pointer TEXT NOT NULL, display_name TEXT, version_raw TEXT,
 manifest_version INTEGER, manifest_sha256 TEXT, enabled INTEGER CHECK(enabled IN(0,1)),
 store_origin INTEGER CHECK(store_origin IN(0,1)),update_origin TEXT,
 required_api TEXT CHECK(json_type(required_api)='array'),optional_api TEXT CHECK(json_type(optional_api)='array'),
 required_hosts TEXT CHECK(json_type(required_hosts)='array'),optional_hosts TEXT CHECK(json_type(optional_hosts)='array'),
 content_scripts TEXT CHECK(json_type(content_scripts)='array'),
 permission_evidence TEXT NOT NULL CHECK(permission_evidence IN ('DECLARED','PARTIAL','UNKNOWN')),
 PRIMARY KEY(tenant,run_id,scope_id,extension_id),
 FOREIGN KEY(tenant,run_id,scope_id) REFERENCES scope(tenant,run_id,scope_id)
) STRICT;
CREATE TABLE finding (
 tenant TEXT NOT NULL,finding_id TEXT NOT NULL, run_a TEXT NOT NULL,run_b TEXT NOT NULL,
 scope_id TEXT NOT NULL,extension_id TEXT NOT NULL,policy_rev TEXT NOT NULL,
 reasons TEXT NOT NULL CHECK(json_type(reasons)='array'),evidence TEXT NOT NULL CHECK(json_valid(evidence)),
 lane TEXT NOT NULL CHECK(lane IN('P1','P2','P3','DATA')),
 score_a INTEGER CHECK(score_a BETWEEN 0 AND 100),score_b INTEGER CHECK(score_b BETWEEN 0 AND 100),
 PRIMARY KEY(tenant,finding_id),CHECK(run_a<>run_b),
 UNIQUE(tenant,run_a,run_b,scope_id,extension_id,policy_rev),
 FOREIGN KEY(tenant,run_a) REFERENCES snapshot(tenant,run_id),
 FOREIGN KEY(tenant,run_b) REFERENCES snapshot(tenant,run_id)
) STRICT;
CREATE TABLE decision_event (
 tenant TEXT NOT NULL,finding_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=1),
 owner_ref TEXT NOT NULL,reviewer_ref TEXT NOT NULL,action TEXT NOT NULL,
 reason TEXT NOT NULL CHECK(length(trim(reason))>0),due_date TEXT NOT NULL,expires_date TEXT,
 external_ref TEXT NOT NULL,decided_at TEXT NOT NULL, CHECK(owner_ref<>reviewer_ref),
 CHECK(action IN('APPROVE','REJECT','NEEDS_DATA','ACK','REOPEN','REVOKE')),
 CHECK(action<>'APPROVE' OR (expires_date IS NOT NULL AND expires_date>=due_date)),
 PRIMARY KEY(tenant,finding_id,revision),
 FOREIGN KEY(tenant,finding_id) REFERENCES finding(tenant,finding_id)
) STRICT;
CREATE TRIGGER decision_update BEFORE UPDATE ON decision_event
BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER decision_delete BEFORE DELETE ON decision_event
BEGIN SELECT RAISE(ABORT,'append only'); END;
