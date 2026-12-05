DROP TABLE IF EXISTS finding_controls_map;
DROP TABLE IF EXISTS finding_threats_map;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS controls;
DROP TABLE IF EXISTS threats;
DROP TABLE IF EXISTS scan_runs;
DROP TABLE IF EXISTS scan_profiles;

CREATE TABLE scan_profiles (
  id SERIAL PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  description TEXT,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE scan_runs (
  id SERIAL PRIMARY KEY,
  profile_id INT NOT NULL REFERENCES scan_profiles(id) ON DELETE CASCADE,
  tool VARCHAR(50) NOT NULL,
  scan_name VARCHAR(255) NOT NULL,
  source_files TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'uploaded',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE threats (
  id INT PRIMARY KEY,
  name VARCHAR(255) NOT NULL
);

CREATE TABLE controls (
  id SERIAL PRIMARY KEY,
  framework VARCHAR(20) NOT NULL,
  control_code VARCHAR(50) NOT NULL,
  title VARCHAR(255)
);

CREATE TABLE findings (
  id BIGSERIAL PRIMARY KEY,
  description TEXT NOT NULL,
  severity VARCHAR(20),
  service VARCHAR(100),
  region VARCHAR(64),
  compliance_refs JSONB,
  details JSONB,
  scan_id INT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE TABLE finding_threats_map (
  id BIGSERIAL PRIMARY KEY,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  threat_id INT NOT NULL REFERENCES threats(id),
  UNIQUE (finding_id, threat_id)
);

CREATE TABLE finding_controls_map (
  id BIGSERIAL PRIMARY KEY,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  control_id INT NOT NULL REFERENCES controls(id),
  UNIQUE (finding_id, control_id)
);

CREATE INDEX idx_findings_scan_id ON findings(scan_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_service ON findings(service);
CREATE INDEX idx_findings_check_id ON findings ((LOWER(compliance_refs->>'check_id')));
CREATE INDEX idx_scan_runs_profile_id ON scan_runs(profile_id);
CREATE INDEX idx_scan_runs_created_at ON scan_runs(created_at);

CREATE INDEX idx_ftm_finding_id ON finding_threats_map(finding_id);
CREATE INDEX idx_ftm_threat_id ON finding_threats_map(threat_id);

CREATE INDEX idx_fcm_finding_id ON finding_controls_map(finding_id);
CREATE INDEX idx_fcm_control_id ON finding_controls_map(control_id);

INSERT INTO threats (id, name) VALUES
(1,'Misconfiguration & Inadequate Change Control'),
(2,'Identity & Access Management (IAM)'),
(3,'Insecure Interfaces & APIs'),
(4,'Inadequate Cloud Security Strategy'),
(5,'Insecure Third-Party Resources'),
(6,'Insecure Software Development'),
(7,'Accidental Data Disclosure'),
(8,'System Vulnerabilities'),
(9,'Limited Cloud Visibility / Observability'),
(10,'Unauthenticated Resource Sharing'),
(11,'Advanced Persistent Threats (APTs)'),
(12,'Others');
