export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type SecurityGrade = "A" | "B" | "C" | "D" | "F";

export type ScanStatus = "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";

export interface LineRange {
  start: number;
  end: number;
}

export interface Finding {
  finding_id: string;
  title?: string;
  category: string;
  cwe: string | null;
  severity: Severity;
  source_file: string;
  line_range: LineRange;
  evidence: string;
  attack_scenario?: string;
  remediation_strategy: string;
  fix_prompt: string;
}

export interface SecurityAuditReport {
  overall_risk_score: number | null;
  security_score: number | null;
  grade: SecurityGrade | null;
  summary: string;
  findings: Finding[];
}

export interface ProductUniquenessReport {
  meaningfulness_score: number;
  uniqueness_score: number;
  modernity_score: number;
  security_posture_score: number;
  verdict: string;
  strengths: string[];
  market_risks: string[];
}

export interface ScanReport {
  scan_id: string;
  target: string;
  status: ScanStatus;
  created_at: string;
  completed_at: string | null;
  security_audit: SecurityAuditReport;
  product_uniqueness_report: ProductUniquenessReport | null;
}

export interface EnqueueScanResponse {
  job_id: string;
  status: ScanStatus;
  target: string;
  stream_url: string;
  cached?: boolean;
}

export interface ScanProgressEvent {
  job_id: string;
  status: ScanStatus;
  step: string;
  progress: number;
  message: string;
  timestamp: string;
}

export interface ScanErrorEvent {
  job_id: string;
  status: ScanStatus;
  error: string;
  timestamp: string;
}
