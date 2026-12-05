"use client";

import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Checkbox from "@mui/material/Checkbox";
import Chip from "@mui/material/Chip";
import CircularProgress from "@mui/material/CircularProgress";
import CloseIcon from "@mui/icons-material/Close";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import Divider from "@mui/material/Divider";
import Drawer from "@mui/material/Drawer";
import FormControl from "@mui/material/FormControl";
import IconButton from "@mui/material/IconButton";
import InputLabel from "@mui/material/InputLabel";
import LinearProgress from "@mui/material/LinearProgress";
import Link from "@mui/material/Link";
import ListSubheader from "@mui/material/ListSubheader";
import MenuItem from "@mui/material/MenuItem";
import Paper from "@mui/material/Paper";
import Select, { SelectChangeEvent } from "@mui/material/Select";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";

type SortDirection = "asc" | "desc";

interface ScanProfile {
  id: number;
  name: string;
  description?: string | null;
  created_at: string;
  scan_count: number;
  finding_count: number;
  last_uploaded_at?: string | null;
}

interface ScanRun {
  id: number;
  profile_id: number;
  tool: string;
  scan_name: string;
  source_files: string;
  status: string;
  created_at: string;
  finding_count: number;
  unique_check_count: number;
}

interface OverviewRow {
  threat_id: number;
  threat_name: string;
  total_violations: number;
  ccm_controls: string;
  cis_benchmarks: string;
  cis_controls: string;
}

interface Finding {
  id: number;
  check_id: string;
  title: string;
  description: string;
  severity: string;
  ccm_controls: string;
  cis_benchmark: string;
  cis_control: string;
  service: string;
  region: string;
  tool: string;
  scan_name: string;
  details?: Record<string, unknown> | null;
}

interface UploadResult {
  stats?: {
    findings_inserted?: number;
    rows_total?: number;
  };
}

const severityOrder: Record<string, number> = {
  critical: 5,
  danger: 5,
  high: 4,
  warning: 4,
  medium: 3,
  low: 2,
  info: 1,
  norequired: 1,
};

const severityChipColor: Record<string, { bg: string; text: string; border: string }> = {
  critical: { bg: "#7f1d1d14", text: "#7f1d1d", border: "#7f1d1d66" },
  danger: { bg: "#7f1d1d14", text: "#7f1d1d", border: "#7f1d1d66" },
  high: { bg: "#b91c1c14", text: "#b91c1c", border: "#b91c1c66" },
  warning: { bg: "#b91c1c14", text: "#b91c1c", border: "#b91c1c66" },
  medium: { bg: "#b4530914", text: "#b45309", border: "#b4530966" },
  low: { bg: "#16653414", text: "#166534", border: "#16653466" },
  info: { bg: "#33415514", text: "#334155", border: "#33415566" },
  norequired: { bg: "#33415514", text: "#334155", border: "#33415566" },
};

const centeredTableSx = {
  "& .MuiTableCell-root": {
    textAlign: "left !important",
    verticalAlign: "middle !important",
  },
  "& .MuiTableCell-paddingCheckbox": {
    width: 56,
    textAlign: "center !important",
  },
  "& .MuiCheckbox-root": {
    p: 0.5,
  },
};

const filterControlSx = {
  minWidth: { xs: "100%", sm: 220 },
  width: { xs: "100%", sm: 220 },
  flex: { xs: "1 1 100%", sm: "1 1 220px" },
};

const textFieldControlSx = {
  "& .MuiOutlinedInput-root": {
    minHeight: 35,
  },
  "& .MuiInputLabel-outlined:not(.MuiInputLabel-shrink)": {
    transform: "translate(14px, 75%) translateY(-50%)",
  },
};

const filterTextFieldSx = {
  ...filterControlSx,
  ...textFieldControlSx,
};

const NO_MINIMUM_SEVERITY_LABEL = "No required";

const PROWLER_SEVERITY_OPTIONS = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "informational", label: "Info" },
];

const SCOUTSUITE_SEVERITY_OPTIONS = [
  { value: "danger", label: "Danger" },
  { value: "warning", label: "Warning" },
  { value: "info", label: "Info" },
];

function formatMinimumSeverity(value: string) {
  const option = [...PROWLER_SEVERITY_OPTIONS, ...SCOUTSUITE_SEVERITY_OPTIONS].find((item) => item.value === value);
  return option?.label || value || NO_MINIMUM_SEVERITY_LABEL;
}

function formatDate(value?: string | null) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString("en-US", { year: "numeric", month: "numeric", day: "numeric" });
}

function formatDateTime(value?: string | null) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("en-US", {
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });
}

function todayInputValue() {
  return new Date().toISOString().slice(0, 10);
}

function escapeHtml(value: string) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeFindingDescriptionHtml(value?: string | null) {
  return escapeHtml(value || "")
    .replace(/&amp;(nbsp|quot|apos|amp|lt|gt);/gi, "&$1;")
    .replace(/&amp;(#\d+|#x[0-9a-f]+);/gi, "&$1;")
    .replace(/&lt;br\s*\/?&gt;/gi, "<br />")
    .replace(/&lt;(\/?)(b|strong|em|i|p|ul|ol|li)\s*&gt;/gi, (_match, slash: string, tag: string) => (
      `<${slash}${tag.toLowerCase()}>`
    ))
    .replace(/\r?\n/g, "<br />");
}

function SortHeader({
  label,
  active,
  direction,
  onClick,
}: {
  label: string;
  active: boolean;
  direction: SortDirection;
  onClick: () => void;
}) {
  return (
    <Button
      variant="text"
      color="inherit"
      onClick={onClick}
      sx={{
        minWidth: 0,
        p: 0,
        color: "inherit",
        fontSize: "inherit",
        fontWeight: "inherit",
        textTransform: "uppercase",
      }}
    >
      <Box component="span">{label}</Box>
      <Box
        component="span"
        sx={{
          ml: 0.75,
          width: 0,
          height: 0,
          color: active ? "inherit" : "text.disabled",
          borderLeft: "4px solid transparent",
          borderRight: "4px solid transparent",
          borderTop: direction === "desc" ? "6px solid currentColor" : 0,
          borderBottom: direction === "asc" ? "6px solid currentColor" : 0,
        }}
      />
    </Button>
  );
}

function SeverityChip({ severity }: { severity: string }) {
  const key = (severity || "").toLowerCase();
  const colors = severityChipColor[key];

  if (!colors) {
    return <Chip label={severity || "-"} size="small" variant="outlined" />;
  }

  return (
    <Chip
      label={severity}
      size="small"
      sx={{
        color: colors.text,
        backgroundColor: colors.bg,
        borderColor: colors.border,
        border: "1px solid",
      }}
    />
  );
}

const emptyReferenceValues = new Set(["", "-", "0", "n/a", "na", "none", "null"]);

function splitReferenceValue(value?: string | null) {
  return (value || "")
    .split(",")
    .map((part) => part.trim())
    .filter((part) => !emptyReferenceValues.has(part.toLowerCase()));
}

function ReferenceText({
  value,
  expanded,
  onToggle,
  maxLines = 2,
}: {
  value?: string | null;
  expanded: boolean;
  onToggle: () => void;
  maxLines?: number;
}) {
  const refs = splitReferenceValue(value);
  const textRef = useRef<HTMLElement>(null);
  const [isOverflowing, setIsOverflowing] = useState(false);

  useEffect(() => {
    if (textRef.current && !expanded) {
      const el = textRef.current;
      if (el.scrollHeight > el.clientHeight) {
        setIsOverflowing(true);
      } else {
        setIsOverflowing(false);
      }
    }
  }, [value, maxLines, expanded]);

  if (!refs.length) {
    return <Typography color="text.secondary">-</Typography>;
  }

  const text = refs.join(", ");

  return (
    <Stack spacing={0.5}>
      <Typography
        ref={textRef}
        variant="body2"
        sx={{
          wordBreak: "break-word",
          ...(!expanded && {
            display: "-webkit-box",
            WebkitLineClamp: maxLines,
            WebkitBoxOrient: "vertical",
            overflow: "hidden",
          }),
        }}
      >
        {text}
      </Typography>
      {isOverflowing && (
        <Button variant="text" size="small" onClick={onToggle} sx={{ alignSelf: "flex-start", p: 0, minWidth: 0 }}>
          {expanded ? "Show less" : "Show full"}
        </Button>
      )}
    </Stack>
  );
}

function getValue<T, K extends keyof T>(row: T, key: K) {
  return row[key];
}

function compareValues(a: unknown, b: unknown) {
  const aNumber = typeof a === "number" ? a : Number.NaN;
  const bNumber = typeof b === "number" ? b : Number.NaN;
  if (!Number.isNaN(aNumber) && !Number.isNaN(bNumber)) {
    return aNumber - bNumber;
  }
  return String(a ?? "").localeCompare(String(b ?? ""), undefined, { numeric: true, sensitivity: "base" });
}

export default function MappingWorkspace({ initialProfileId }: { initialProfileId?: number }) {
  const router = useRouter();

  const [activeProfileId, setActiveProfileId] = useState<number | null>(initialProfileId || null);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [profilesLoading, setProfilesLoading] = useState(false);
  const [profilesError, setProfilesError] = useState("");
  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [creatingProfile, setCreatingProfile] = useState(false);

  const [activeProfile, setActiveProfile] = useState<ScanProfile | null>(null);
  const [scans, setScans] = useState<ScanRun[]>([]);
  const [reportsSelectionMode, setReportsSelectionMode] = useState(false);
  const [selectedScanIds, setSelectedScanIds] = useState<number[]>([]);
  const [filterScanIds, setFilterScanIds] = useState<number[]>([]);
  const [engagementError, setEngagementError] = useState("");
  const [engagementLoading, setEngagementLoading] = useState(false);
  const [reportsPage, setReportsPage] = useState(1);
  const reportsPerPage = 2;


  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadTool, setUploadTool] = useState("prowler");
  const [uploadToolAutoDetected, setUploadToolAutoDetected] = useState(false);
  const [uploadName, setUploadName] = useState("");
  const [uploadDate, setUploadDate] = useState(todayInputValue());
  const [uploadMinimumSeverity, setUploadMinimumSeverity] = useState("");
  const [uploadFiles, setUploadFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState("");

  const [tool, setTool] = useState("");
  const [service, setService] = useState("");
  const [serviceSearch, setServiceSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [overview, setOverview] = useState<OverviewRow[]>([]);
  const [loadingOverview, setLoadingOverview] = useState(false);
  const [overviewError, setOverviewError] = useState("");
  const [overviewSortKey, setOverviewSortKey] = useState<keyof OverviewRow>("threat_id");
  const [overviewSortDirection, setOverviewSortDirection] = useState<SortDirection>("asc");
  const [expandedReferences, setExpandedReferences] = useState<Record<string, boolean>>({});

  const [selectedThreat, setSelectedThreat] = useState<number | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [findingsError, setFindingsError] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingsSortKey, setFindingsSortKey] = useState<keyof Finding>("id");
  const [findingsSortDirection, setFindingsSortDirection] = useState<SortDirection>("desc");
  const [findingsPage, setFindingsPage] = useState(1);
  const [findingsPerPage, setFindingsPerPage] = useState(5);
  const [drawerFinding, setDrawerFinding] = useState<Finding | null>(null);

  const totalViolations = useMemo(
    () => overview.reduce((sum, row) => sum + Number(row.total_violations || 0), 0),
    [overview]
  );

  const uniqueChecks = useMemo(
    () => scans.reduce((sum, scan) => sum + Number(scan.unique_check_count || 0), 0),
    [scans]
  );
  const reportsTableColumnCount = reportsSelectionMode ? 7 : 6;

  const SCOUTSUITE_SERVICES = [
    "acm", "cloudformation", "cloudfront", "cloudtrail", "cloudwatch",
    "config", "ec2", "elb", "elbv2", "iam", "kms", "rds", "redshift",
    "route53", "s3", "ses", "sns", "sqs", "vpc",
  ];

  const PROWLER_SERVICES = [
    "accessanalyzer", "account", "acm", "apigateway", "apigatewayv2",
    "appstream", "appsync", "athena", "autoscaling", "awslambda",
    "backup", "bedrock", "cloudformation", "cloudfront", "cloudtrail",
    "cloudwatch", "codeartifact", "codebuild", "codepipeline", "cognito",
    "config", "datasync", "directconnect", "directoryservice", "dlm",
    "dms", "documentdb", "drs", "dynamodb", "ec2", "ecr", "ecs", "efs",
    "eks", "elasticache", "elasticbeanstalk", "elb", "elbv2", "emr",
    "eventbridge", "firehose", "fms", "fsx", "glacier", "glue",
    "guardduty", "iam", "inspector2", "kafka", "kinesis", "kms",
    "lightsail", "macie", "memorydb", "mq", "neptune", "networkfirewall",
    "opensearch", "organizations", "rds", "redshift", "resourceexplorer2",
    "route53", "s3", "sagemaker", "secretsmanager", "securityhub",
    "servicecatalog", "ses", "shield", "sns", "sqs", "ssm", "ssmincidents",
    "stepfunctions", "storagegateway", "transfer", "trustedadvisor",
    "vpc", "waf", "wafv2", "wellarchitected", "workspaces",
  ];

  const serviceOptions = useMemo(() => {
    if (tool === "scoutsuite") {
      return [...SCOUTSUITE_SERVICES].sort();
    }
    if (tool === "prowler") {
      return [...PROWLER_SERVICES].sort();
    }
    const values = new Set<string>([...PROWLER_SERVICES, ...SCOUTSUITE_SERVICES]);
    findings.forEach((finding) => {
      if (finding.service) values.add(finding.service);
    });
    return Array.from(values).sort();
  }, [tool, findings]);

  const severityOptions = useMemo(() => {
    if (tool === "scoutsuite") {
      return SCOUTSUITE_SEVERITY_OPTIONS;
    }
    return PROWLER_SEVERITY_OPTIONS;
  }, [tool]);

  const uploadSeverityOptions = useMemo(() => {
    if (uploadTool === "scoutsuite") {
      return SCOUTSUITE_SEVERITY_OPTIONS;
    }
    return PROWLER_SEVERITY_OPTIONS.filter((option) => option.value !== "informational");
  }, [uploadTool]);

  const sortedOverview = useMemo(() => {
    return [...overview].sort((a, b) => {
      const result = compareValues(a[overviewSortKey], b[overviewSortKey]);
      return overviewSortDirection === "asc" ? result : -result;
    });
  }, [overview, overviewSortDirection, overviewSortKey]);

  const visibleFindings = useMemo(() => {
    const query = findingSearch.trim().toLowerCase();
    const filtered = query
      ? findings.filter((finding) =>
        [
          finding.check_id,
          finding.title,
          finding.description,
          finding.severity,
          finding.ccm_controls,
          finding.cis_benchmark,
          finding.cis_control,
          finding.service,
          finding.region,
          finding.scan_name,
        ]
          .join(" ")
          .toLowerCase()
          .includes(query)
      )
      : findings;

    return [...filtered].sort((a, b) => {
      const av = findingsSortKey === "severity" ? severityOrder[a.severity?.toLowerCase()] || 0 : getValue(a, findingsSortKey);
      const bv = findingsSortKey === "severity" ? severityOrder[b.severity?.toLowerCase()] || 0 : getValue(b, findingsSortKey);
      const result = compareValues(av, bv);
      return findingsSortDirection === "asc" ? result : -result;
    });
  }, [findingSearch, findings, findingsSortDirection, findingsSortKey]);

  function toggleOverviewSort(key: keyof OverviewRow) {
    if (overviewSortKey === key) {
      setOverviewSortDirection((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setOverviewSortKey(key);
    setOverviewSortDirection(key === "total_violations" ? "desc" : "asc");
  }

  function toggleFindingSort(key: keyof Finding) {
    if (findingsSortKey === key) {
      setFindingsSortDirection((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setFindingsSortKey(key);
    setFindingsSortDirection(key === "id" || key === "severity" ? "desc" : "asc");
  }

  function handleToolChange(nextTool: string) {
    const nextOptions = nextTool === "scoutsuite" ? SCOUTSUITE_SEVERITY_OPTIONS : PROWLER_SEVERITY_OPTIONS;
    setTool(nextTool);
    if (severity && !nextOptions.some((option) => option.value === severity)) {
      setSeverity("");
    }
  }

  function handleUploadToolChange(nextTool: string) {
    const nextOptions = nextTool === "scoutsuite"
      ? SCOUTSUITE_SEVERITY_OPTIONS
      : PROWLER_SEVERITY_OPTIONS.filter((option) => option.value !== "informational");
    setUploadTool(nextTool);
    if (uploadMinimumSeverity && !nextOptions.some((option) => option.value === uploadMinimumSeverity)) {
      setUploadMinimumSeverity("");
    }
  }

  function renderReferenceValue(key: string, value?: string | null, maxLines = 2) {
    return (
      <ReferenceText
        value={value}
        expanded={Boolean(expandedReferences[key])}
        maxLines={maxLines}
        onToggle={() =>
          setExpandedReferences((current) => ({
            ...current,
            [key]: !current[key],
          }))
        }
      />
    );
  }

  function renderFindingsPanel(threatName: string) {
    return (
      <Box sx={{ py: 1 }}>
        <Stack direction={{ xs: "column", md: "row" }} justifyContent="space-between" gap={1.5} sx={{ mb: 1.5 }}>
          <Typography variant="h3">{threatName}</Typography>
          <TextField
            size="small"
            label="Search findings"
            value={findingSearch}
            onChange={(event) => {
              setFindingSearch(event.target.value);
              setFindingsPage(1);
            }}
            sx={{ ...textFieldControlSx, minWidth: { md: 360 } }}
          />
        </Stack>
        {loadingFindings ? (
          <Box sx={{ display: "flex", justifyContent: "center", py: 3 }}>
            <CircularProgress />
          </Box>
        ) : findingsError ? (
          <Alert severity="error">{findingsError}</Alert>
        ) : (
          <>
            <TableContainer component={Paper} variant="outlined">
              <Table
                size="small"
                sx={{
                  ...centeredTableSx,
                  tableLayout: "fixed",
                  "& .MuiTableCell-root": {
                    ...centeredTableSx["& .MuiTableCell-root"],
                    px: 1,
                  },
                }}
              >
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ width: 190 }}>
                      <SortHeader
                        label="Check ID"
                        active={findingsSortKey === "check_id"}
                        direction={findingsSortDirection}
                        onClick={() => toggleFindingSort("check_id")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 280 }}>Description</TableCell>
                    <TableCell sx={{ width: 125 }}>AWS CIS</TableCell>
                    <TableCell sx={{ width: 125 }}>CIS Control</TableCell>
                    <TableCell sx={{ width: 125 }}>CCMv4</TableCell>
                    <TableCell sx={{ width: 100 }}>
                      <SortHeader
                        label="Severity"
                        active={findingsSortKey === "severity"}
                        direction={findingsSortDirection}
                        onClick={() => toggleFindingSort("severity")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 105 }}>
                      <SortHeader
                        label="Service"
                        active={findingsSortKey === "service"}
                        direction={findingsSortDirection}
                        onClick={() => toggleFindingSort("service")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 110 }}>
                      <SortHeader
                        label="Region"
                        active={findingsSortKey === "region"}
                        direction={findingsSortDirection}
                        onClick={() => toggleFindingSort("region")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 130 }}>Report</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {visibleFindings.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={9}>
                        <Typography color="text.secondary" sx={{ py: 2 }}>
                          No findings match the current filters.
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ) : (
                    visibleFindings
                      .slice((findingsPage - 1) * findingsPerPage, findingsPage * findingsPerPage)
                      .map((finding) => (
                        <TableRow key={finding.id} hover sx={{ cursor: "pointer" }} onClick={() => setDrawerFinding(finding)}>
                          <TableCell
                            sx={{
                              fontFamily: "var(--font-geist-mono)",
                              wordBreak: "break-word",
                            }}
                          >
                            {finding.check_id || "-"}
                          </TableCell>
                          <TableCell
                            sx={{
                              wordBreak: "break-word",
                              textAlign: "left",
                              verticalAlign: "middle",
                            }}
                          >
                            <Box
                              sx={{
                                textAlign: "left",
                                "& p": { m: 0, mb: 1, textAlign: "left" },
                                "& p:last-of-type": { mb: 0 },
                                "& ul, & ol": { my: 0.5, pl: 2.5 },
                                "& li": { mb: 0.25 },
                                "& *": { textAlign: "left" },
                              }}
                              dangerouslySetInnerHTML={{ __html: sanitizeFindingDescriptionHtml(finding.description) }}
                            />
                          </TableCell>
                          <TableCell>
                            {renderReferenceValue(`finding:${finding.id}:aws-cis`, finding.cis_benchmark)}
                          </TableCell>
                          <TableCell>
                            {renderReferenceValue(`finding:${finding.id}:cis-control`, finding.cis_control)}
                          </TableCell>
                          <TableCell>
                            {renderReferenceValue(`finding:${finding.id}:ccmv4`, finding.ccm_controls)}
                          </TableCell>
                          <TableCell>
                            <SeverityChip severity={finding.severity} />
                          </TableCell>
                          <TableCell>{finding.service || "-"}</TableCell>
                          <TableCell>{finding.region || "-"}</TableCell>
                          <TableCell sx={{ wordBreak: "break-word" }}>{finding.scan_name}</TableCell>
                        </TableRow>
                      ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
            <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mt: 1 }}>
              <Stack direction="row" alignItems="center" spacing={1}>
                <Typography variant="body2" color="text.secondary" sx={{ whiteSpace: "nowrap" }}>
                  Rows per page:
                </Typography>
                <Select
                  size="small"
                  value={findingsPerPage}
                  onChange={(e: SelectChangeEvent<number>) => {
                    setFindingsPerPage(Number(e.target.value));
                    setFindingsPage(1);
                  }}
                  sx={{ fontSize: "0.8rem", height: 28, minWidth: 58, ".MuiSelect-select": { py: "2px", pr: "28px !important" }, ".MuiSelect-icon": { right: 4 } }}
                >
                  {[5, 10, 25, 50].map((n) => (
                    <MenuItem key={n} value={n}>{n}</MenuItem>
                  ))}
                </Select>
              </Stack>
              {visibleFindings.length > findingsPerPage && (
                <Stack direction="row" alignItems="center" spacing={1}>
                  <Typography variant="body2" color="text.secondary">
                    {(findingsPage - 1) * findingsPerPage + 1}–{Math.min(findingsPage * findingsPerPage, visibleFindings.length)} of {visibleFindings.length}
                  </Typography>
                  <Button
                    size="small"
                    variant="text"
                    disabled={findingsPage <= 1}
                    onClick={() => setFindingsPage((p) => p - 1)}
                    sx={{ minWidth: 0 }}
                  >
                    ‹
                  </Button>
                  <Typography variant="body2" color="text.secondary">
                    {findingsPage} of {Math.ceil(visibleFindings.length / findingsPerPage)}
                  </Typography>
                  <Button
                    size="small"
                    variant="text"
                    disabled={findingsPage >= Math.ceil(visibleFindings.length / findingsPerPage)}
                    onClick={() => setFindingsPage((p) => p + 1)}
                    sx={{ minWidth: 0 }}
                  >
                    ›
                  </Button>
                </Stack>
              )}
            </Stack>
          </>
        )}
      </Box>
    );
  }

  const fetchProfiles = useCallback(async () => {
    setProfilesLoading(true);
    setProfilesError("");
    try {
      const res = await fetch(`/scan-profiles`);
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Profiles failed: ${res.status}`);
      setProfiles(data.data || []);
    } catch (err) {
      setProfilesError(err instanceof Error ? err.message : String(err));
      setProfiles([]);
    } finally {
      setProfilesLoading(false);
    }
  }, []);

  const fetchActiveProfile = useCallback(async () => {
    if (!activeProfileId) return;
    setEngagementLoading(true);
    setEngagementError("");
    try {
      const [profileRes, scansRes] = await Promise.all([
        fetch(`/scan-profiles/${activeProfileId}`),
        fetch(`/scan-profiles/${activeProfileId}/scans`),
      ]);
      const profileData = await profileRes.json();
      const scansData = await scansRes.json();
      if (!profileRes.ok) throw new Error(profileData?.error || `Profile failed: ${profileRes.status}`);
      if (!scansRes.ok) throw new Error(scansData?.error || `Scans failed: ${scansRes.status}`);
      setActiveProfile(profileData.data);
      setScans(scansData.data || []);
    } catch (err) {
      setEngagementError(err instanceof Error ? err.message : String(err));
      setActiveProfile(null);
      setScans([]);
    } finally {
      setEngagementLoading(false);
    }
  }, [activeProfileId]);

  const fetchOverview = useCallback(async () => {
    if (!activeProfileId) return;
    setLoadingOverview(true);
    setOverviewError("");
    try {
      const params = new URLSearchParams();
      params.set("profile_id", String(activeProfileId));
      params.set("page", "1");
      params.set("page_size", "100");
      if (tool) params.set("tool", tool);
      if (service) params.set("service", service);
      if (severity) params.set("severity", severity);
      if (filterScanIds.length) params.set("scan_ids", filterScanIds.join(","));

      const res = await fetch(`/overview?${params.toString()}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Overview failed: ${res.status}`);
      setOverview(data.data || []);
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : String(err));
      setOverview([]);
    } finally {
      setLoadingOverview(false);
    }
  }, [activeProfileId, filterScanIds, service, severity, tool]);

  const fetchFindings = useCallback(
    async (threatId: number) => {
      if (!activeProfileId) return;
      setSelectedThreat(threatId);
      setFindingsPage(1);
      setLoadingFindings(true);
      setFindingsError("");
      try {
        const params = new URLSearchParams();
        params.set("profile_id", String(activeProfileId));
        params.set("page", "1");
        params.set("page_size", "500");
        if (tool) params.set("tool", tool);
        if (service) params.set("service", service);
        if (severity) params.set("severity", severity);
        if (filterScanIds.length) params.set("scan_ids", filterScanIds.join(","));

        const res = await fetch(`/threat/${threatId}/findings?${params.toString()}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data?.error || `Findings failed: ${res.status}`);
        setFindings(data.data || []);
      } catch (err) {
        setFindingsError(err instanceof Error ? err.message : String(err));
        setFindings([]);
      } finally {
        setLoadingFindings(false);
      }
    },
    [activeProfileId, filterScanIds, service, severity, tool]
  );

  function toggleFindingsForThreat(threatId: number) {
    if (selectedThreat === threatId) {
      setSelectedThreat(null);
      setFindings([]);
      setFindingsError("");
      return;
    }

    void fetchFindings(threatId);
  }

  function resetUploadForm() {
    setUploadName("");
    setUploadDate(todayInputValue());
    setUploadMinimumSeverity("");
    setUploadTool("prowler");
    setUploadToolAutoDetected(false);
    setUploadFiles([]);
    setUploadResult("");
  }

  async function detectToolFromFile(file: File): Promise<"prowler" | "scoutsuite" | null> {
    const form = new FormData();
    form.append("file", file);
    const res = await fetch("/scan/validate", { method: "POST", body: form });
    const data: { tool?: "prowler" | "scoutsuite"; error?: string } = await res.json();
    if (!res.ok) {
      throw new Error(data?.error || `validation failed: ${res.status}`);
    }
    return data.tool || null;
  }

  async function handleFileSelect(files: File[]) {
    const file = files[0];
    if (!file) {
      setUploadFiles([]);
      setUploadToolAutoDetected(false);
      setUploadResult("");
      return;
    }

    setUploadResult("");
    let detected: "prowler" | "scoutsuite" | null = null;
    try {
      detected = await detectToolFromFile(file);
    } catch (err) {
      setUploadFiles([]);
      setUploadToolAutoDetected(false);
      setUploadResult(`Invalid file: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }

    if (detected) {
      setUploadFiles([file]);
      handleUploadToolChange(detected);
      setUploadToolAutoDetected(true);
    } else {
      setUploadFiles([]);
      setUploadToolAutoDetected(false);
      setUploadResult("Invalid file: unable to detect scan type. The file structure does not match Prowler or ScoutSuite format.");
    }
  }

  function validateUploadForm(requireFile: boolean) {
    if (!uploadName.trim()) {
      setUploadResult("Scan title is required.");
      return false;
    }
    if (requireFile && uploadFiles.length === 0) {
      setUploadResult("Choose a report file.");
      return false;
    }
    return true;
  }

  async function uploadFilesToProfile(profileId: number) {
    let inserted = 0;
    for (const file of uploadFiles) {
      const form = new FormData();
      form.append("profile_id", String(profileId));
      form.append("tool", uploadTool);
      form.append("scan_name", uploadName.trim());
      form.append("scan_completion_date", uploadDate);
      if (uploadMinimumSeverity) {
        form.append("minimum_severity", uploadMinimumSeverity);
      }
      form.append("file", file);

      const res = await fetch(`/scan/upload`, { method: "POST", body: form });
      const data: UploadResult & { error?: string } = await res.json();
      if (!res.ok) throw new Error(data?.error || `Upload failed: ${res.status}`);
      inserted += Number(data.stats?.findings_inserted || 0);
    }
    return inserted;
  }

  async function createProfile() {
    if (!validateUploadForm(true)) {
      return;
    }

    setCreatingProfile(true);
    setUploadResult("");
    setProfilesError("");
    try {
      const res = await fetch(`/scan-profiles`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: uploadName.trim(),
          description: `Minimum severity: ${formatMinimumSeverity(uploadMinimumSeverity)}; Scan completion date: ${formatDate(uploadDate)}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Create failed: ${res.status}`);

      await uploadFilesToProfile(data.data.id);
      resetUploadForm();
      setProfileDialogOpen(false);
      router.push(`/engagement/${data.data.id}`);
      setActiveProfileId(data.data.id);
    } catch (err) {
      setUploadResult(err instanceof Error ? err.message : String(err));
    } finally {
      setCreatingProfile(false);
    }
  }

  function openProfile(profileId: number) {
    setActiveProfileId(profileId);
    setReportsSelectionMode(false);
    setSelectedScanIds([]);
    router.push(`/engagement/${profileId}`);
  }

  function returnToList() {
    setActiveProfileId(null);
    setActiveProfile(null);
    setScans([]);
    setReportsSelectionMode(false);
    setSelectedScanIds([]);
    router.push("/");
  }

  async function uploadReports() {
    if (!activeProfileId || !validateUploadForm(true)) {
      return;
    }

    setUploading(true);
    setUploadResult("");
    try {
      const inserted = await uploadFilesToProfile(activeProfileId);
      setUploadResult(`Imported ${inserted} findings from ${uploadFiles.length} report(s).`);
      resetUploadForm();
      setUploadOpen(false);
      await Promise.all([fetchActiveProfile(), fetchOverview()]);
      if (selectedThreat) await fetchFindings(selectedThreat);
    } catch (err) {
      setUploadResult(err instanceof Error ? err.message : String(err));
    } finally {
      setUploading(false);
    }
  }

  async function deleteSelectedScans() {
    if (!selectedScanIds.length) return;
    setEngagementError("");
    try {
      const res = await fetch(`/scan-runs/bulk-delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids: selectedScanIds }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Delete failed: ${res.status}`);
      setReportsSelectionMode(false);
      setSelectedScanIds([]);
      setFilterScanIds((current) => current.filter((id) => !selectedScanIds.includes(id)));
      await Promise.all([fetchActiveProfile(), fetchOverview()]);
      setSelectedThreat(null);
      setFindings([]);
    } catch (err) {
      setEngagementError(err instanceof Error ? err.message : String(err));
    }
  }

  async function deduplicateProfile() {
    if (!activeProfileId) return;
    setEngagementError("");
    try {
      const res = await fetch(`/scan-profiles/${activeProfileId}/deduplicate`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Deduplicate failed: ${res.status}`);
      setEngagementError(`Deduplication completed. Removed ${data.deleted_count || 0} duplicate finding(s).`);
      await Promise.all([fetchActiveProfile(), fetchOverview()]);
      if (selectedThreat) await fetchFindings(selectedThreat);
    } catch (err) {
      setEngagementError(err instanceof Error ? err.message : String(err));
    }
  }

  async function deleteProfile() {
    if (!activeProfileId) return;
    const confirmed = window.confirm("Delete this scan profile and all imported reports?");
    if (!confirmed) return;

    try {
      const res = await fetch(`/scan-profiles/${activeProfileId}`, { method: "DELETE" });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || `Delete failed: ${res.status}`);
      returnToList();
      await fetchProfiles();
    } catch (err) {
      setEngagementError(err instanceof Error ? err.message : String(err));
    }
  }

  useEffect(() => {
    if (!activeProfileId) {
      void Promise.resolve().then(fetchProfiles);
    }
  }, [activeProfileId, fetchProfiles]);

  useEffect(() => {
    if (!activeProfileId) return;
    void Promise.resolve().then(fetchActiveProfile);
  }, [activeProfileId, fetchActiveProfile]);

  useEffect(() => {
    if (!activeProfileId) return;
    void Promise.resolve().then(fetchOverview);
  }, [activeProfileId, fetchOverview]);

  useEffect(() => {
    if (selectedThreat) {
      void Promise.resolve().then(() => fetchFindings(selectedThreat));
    }
  }, [fetchFindings, selectedThreat]);

  function renderUploadForm() {
    return (
      <Stack spacing={2}>
        <TextField
          label="Scan Title"
          value={uploadName}
          onChange={(event) => setUploadName(event.target.value)}
          size="small"
          required
          fullWidth
          sx={{
            ...textFieldControlSx,
            "& .MuiInputLabel-outlined:not(.MuiInputLabel-shrink)": {
              transform: "translate(14px, 7px) scale(1)",
            },
          }}
        />
        <TextField
          label="Scan Completion Date"
          type="date"
          value={uploadDate}
          onChange={(event) => setUploadDate(event.target.value)}
          size="small"
          fullWidth
          sx={textFieldControlSx}
          slotProps={{ inputLabel: { shrink: true } }}
        />
        <FormControl size="small" fullWidth>
          <InputLabel shrink>Minimum severity</InputLabel>
          <Select
            value={uploadMinimumSeverity}
            label="Minimum severity"
            displayEmpty
            renderValue={(selected) => formatMinimumSeverity(selected)}
            onChange={(event: SelectChangeEvent) => setUploadMinimumSeverity(event.target.value)}
          >
            <MenuItem value="">{NO_MINIMUM_SEVERITY_LABEL}</MenuItem>
            {uploadSeverityOptions.map((option) => (
              <MenuItem key={option.value} value={option.value}>{option.label}</MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small" fullWidth>
          <InputLabel>Scan type (can be auto-detected)</InputLabel>
          <Select
            value={uploadTool}
            label="Scan type (can be auto-detected)"
            disabled={uploadToolAutoDetected}
            onChange={(event: SelectChangeEvent) => handleUploadToolChange(event.target.value)}
          >
            <MenuItem value="prowler">Prowler</MenuItem>
            <MenuItem value="scoutsuite">ScoutSuite</MenuItem>
          </Select>
          {uploadToolAutoDetected && (
            <Typography variant="caption" color="success.main" sx={{ mt: 0.5 }}>
              Auto-detected: {uploadTool === "scoutsuite" ? "ScoutSuite" : "Prowler"}
            </Typography>
          )}
        </FormControl>
        <Button
          component="label"
          variant="outlined"
          sx={{
            alignSelf: "stretch",
            justifyContent: "flex-start",
            minHeight: 44,
            px: 2,
          }}
        >
          {uploadFiles[0]?.name || "Upload file"}
          <input
            hidden
            type="file"
            accept=".csv,.json,.html,.htm,.js"
            onChange={(event) => handleFileSelect(Array.from(event.target.files || []).slice(0, 1))}
          />
        </Button>
        {uploadResult && (
          <Alert severity={uploadResult.startsWith("Imported") ? "success" : "error"}>{uploadResult}</Alert>
        )}
      </Stack>
    );
  }

  function renderImportDialog() {
    const close = () => setUploadOpen(false);
    const working = uploading;

    return (
      <Dialog open={uploadOpen} onClose={close} maxWidth="md" fullWidth>
        <DialogTitle>Add scans</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 1 }}>{renderUploadForm()}</Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={close}>Cancel</Button>
          <Button variant="contained" onClick={uploadReports} disabled={working}>
            {working ? "Importing..." : "Import"}
          </Button>
        </DialogActions>
      </Dialog>
    );
  }

  function renderProfileDialog() {
    const close = () => setProfileDialogOpen(false);

    return (
      <Dialog open={profileDialogOpen} onClose={close} maxWidth="md" fullWidth>
        <DialogTitle>Upload profile</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 1 }}>{renderUploadForm()}</Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={close}>Cancel</Button>
          <Button variant="contained" onClick={createProfile} disabled={creatingProfile}>
            {creatingProfile ? "Importing..." : "Import"}
          </Button>
        </DialogActions>
      </Dialog>
    );
  }

  function renderFindingDetailDrawer() {
    if (!drawerFinding) return null;

    const details = (drawerFinding.details || {}) as Record<string, any>;
    const isScoutSuite = drawerFinding.tool === "scoutsuite";
    const isProwler = drawerFinding.tool === "prowler";

    return (
      <Drawer
        anchor="right"
        open={Boolean(drawerFinding)}
        onClose={() => setDrawerFinding(null)}
        PaperProps={{
          sx: {
            width: { xs: "100%", sm: 540 },
            p: 3,
            boxSizing: "border-box",
          },
        }}
      >
        <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", mb: 2 }}>
          <Typography variant="h6" sx={{ fontWeight: 600, wordBreak: "break-word", pr: 1 }}>
            {drawerFinding.check_id || "Finding Details"}
          </Typography>
          <IconButton onClick={() => setDrawerFinding(null)} size="small">
            <CloseIcon />
          </IconButton>
        </Box>
        <Divider sx={{ mb: 2 }} />

        <Stack spacing={2.5}>
          {/* Header Summary */}
          <Box>
            <Typography variant="subtitle2" color="text.secondary" gutterBottom>
              TITLE & SEVERITY
            </Typography>
            <Typography variant="body1" sx={{ fontWeight: 500, mb: 1 }}>
              {drawerFinding.title || drawerFinding.description}
            </Typography>
            <Stack direction="row" spacing={1} flexWrap="wrap" gap={0.5}>
              <SeverityChip severity={drawerFinding.severity} />
              {drawerFinding.service && (
                <Chip size="small" label={`Service: ${drawerFinding.service}`} variant="outlined" />
              )}
              {drawerFinding.region && (
                <Chip size="small" label={`Region: ${drawerFinding.region}`} variant="outlined" />
              )}
              {drawerFinding.tool && (
                <Chip size="small" label={`Tool: ${drawerFinding.tool.toUpperCase()}`} color="primary" variant="outlined" />
              )}
            </Stack>
          </Box>

          {/* Description & Rationale */}
          {(drawerFinding.description || details.rationale) && (
            <Box>
              <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                DESCRIPTION / RATIONALE
              </Typography>
              <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#f8fafc" }}>
                <Box
                  sx={{
                    fontSize: "0.875rem",
                    "& p": { m: 0, mb: 1 },
                    "& p:last-of-type": { mb: 0 },
                    "& ul, & ol": { my: 0.5, pl: 2.5 },
                  }}
                  dangerouslySetInnerHTML={{
                    __html: sanitizeFindingDescriptionHtml(
                      (details.rationale as string) || drawerFinding.description
                    ),
                  }}
                />
              </Paper>
            </Box>
          )}

          {/* Security Mappings */}
          <Box>
            <Typography variant="subtitle2" color="text.secondary" gutterBottom>
              SECURITY MAPPINGS
            </Typography>
            <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#f8fafc" }}>
              <Stack spacing={1}>
                {drawerFinding.ccm_controls && (
                  <Box>
                    <Typography variant="caption" color="text.secondary">CCMv4 Controls:</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{drawerFinding.ccm_controls}</Typography>
                  </Box>
                )}
                {drawerFinding.cis_benchmark && (
                  <Box>
                    <Typography variant="caption" color="text.secondary">CIS AWS Benchmark:</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{drawerFinding.cis_benchmark}</Typography>
                  </Box>
                )}
                {drawerFinding.cis_control && (
                  <Box>
                    <Typography variant="caption" color="text.secondary">CIS Controls:</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>{drawerFinding.cis_control}</Typography>
                  </Box>
                )}
              </Stack>
            </Paper>
          </Box>

          {/* Remediation */}
          {(details.remediation || details.Remediation) && (
            <Box>
              <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                REMEDIATION
              </Typography>
              <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#eff6ff", borderColor: "#bfdbfe" }}>
                {typeof details.remediation === "string" && (
                  <Typography variant="body2">{details.remediation}</Typography>
                )}
                {details.Remediation?.Recommendation && (
                  <Stack spacing={1}>
                    {details.Remediation.Recommendation.Text && (
                      <Typography variant="body2">{details.Remediation.Recommendation.Text}</Typography>
                    )}
                    {details.Remediation.Recommendation.Url && (
                      <Link
                        href={details.Remediation.Recommendation.Url}
                        target="_blank"
                        rel="noopener"
                        variant="body2"
                        underline="hover"
                      >
                        View Recommendation Docs →
                      </Link>
                    )}
                  </Stack>
                )}
              </Paper>
            </Box>
          )}

          {/* ScoutSuite Specific Details */}
          {isScoutSuite && (
            <>
              {(details.path || details.display_path || details.dashboard_name) && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    SCOUTSUITE PATH INFO
                  </Typography>
                  <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#f8fafc" }}>
                    <Stack spacing={0.5}>
                      {details.dashboard_name && (
                        <Typography variant="body2">
                          <strong>Dashboard:</strong> {details.dashboard_name}
                        </Typography>
                      )}
                      {details.display_path && (
                        <Typography variant="body2" sx={{ fontFamily: "var(--font-geist-mono)", fontSize: "0.8rem" }}>
                          <strong>Display Path:</strong> {details.display_path}
                        </Typography>
                      )}
                      {details.path && (
                        <Typography variant="body2" sx={{ fontFamily: "var(--font-geist-mono)", fontSize: "0.8rem" }}>
                          <strong>Resource Path:</strong> {details.path}
                        </Typography>
                      )}
                      {(details.checked_items !== undefined || details.flagged_items !== undefined) && (
                        <Typography variant="body2">
                          <strong>Flagged / Checked:</strong> {details.flagged_items ?? 0} / {details.checked_items ?? 0}
                        </Typography>
                      )}
                    </Stack>
                  </Paper>
                </Box>
              )}

              {Array.isArray(details.items) && details.items.length > 0 && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    AFFECTED ITEMS ({details.items.length})
                  </Typography>
                  <Paper variant="outlined" sx={{ p: 1.5, maxHeight: 200, overflowY: "auto", backgroundColor: "#f8fafc" }}>
                    <Stack spacing={0.5}>
                      {details.items.map((item: string, idx: number) => (
                        <Typography key={idx} variant="caption" sx={{ fontFamily: "var(--font-geist-mono)", wordBreak: "break-all" }}>
                          • {item}
                        </Typography>
                      ))}
                    </Stack>
                  </Paper>
                </Box>
              )}

              {Array.isArray(details.references) && details.references.length > 0 && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    REFERENCES
                  </Typography>
                  <Stack spacing={0.5}>
                    {details.references.map((ref: string, idx: number) => (
                      <Link key={idx} href={ref} target="_blank" rel="noopener" variant="body2" underline="hover">
                        {ref}
                      </Link>
                    ))}
                  </Stack>
                </Box>
              )}
            </>
          )}

          {/* Prowler Specific Details */}
          {isProwler && (
            <>
              {Array.isArray(details.Resources) && details.Resources.length > 0 && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    PROWLER RESOURCES ({details.Resources.length})
                  </Typography>
                  <Paper variant="outlined" sx={{ p: 1.5, maxHeight: 200, overflowY: "auto", backgroundColor: "#f8fafc" }}>
                    <Stack spacing={1}>
                      {details.Resources.map((res: any, idx: number) => (
                        <Box key={idx}>
                          <Typography variant="body2" sx={{ fontWeight: 500, fontFamily: "var(--font-geist-mono)", wordBreak: "break-all" }}>
                            {res.Id || res.Type}
                          </Typography>
                          {res.Type && <Typography variant="caption" color="text.secondary">Type: {res.Type} | </Typography>}
                          {res.Region && <Typography variant="caption" color="text.secondary">Region: {res.Region}</Typography>}
                        </Box>
                      ))}
                    </Stack>
                  </Paper>
                </Box>
              )}

              {details.Compliance?.RelatedRequirements && Array.isArray(details.Compliance.RelatedRequirements) && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    COMPLIANCE REQUIREMENTS ({details.Compliance.RelatedRequirements.length})
                  </Typography>
                  <Paper variant="outlined" sx={{ p: 1.5, maxHeight: 150, overflowY: "auto", backgroundColor: "#f8fafc" }}>
                    <Stack direction="row" flexWrap="wrap" gap={0.5}>
                      {details.Compliance.RelatedRequirements.map((req: string, idx: number) => (
                        <Chip key={idx} size="small" label={req} variant="outlined" />
                      ))}
                    </Stack>
                  </Paper>
                </Box>
              )}

              {(details.ProductArn || details.AwsAccountId) && (
                <Box>
                  <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                    METADATA
                  </Typography>
                  <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#f8fafc" }}>
                    <Stack spacing={0.5}>
                      {details.AwsAccountId && (
                        <Typography variant="body2">
                          <strong>AWS Account ID:</strong> {details.AwsAccountId}
                        </Typography>
                      )}
                      {details.ProductArn && (
                        <Typography variant="caption" color="text.secondary" sx={{ wordBreak: "break-all" }}>
                          <strong>ProductArn:</strong> {details.ProductArn}
                        </Typography>
                      )}
                    </Stack>
                  </Paper>
                </Box>
              )}
            </>
          )}

          {/* Raw Json Details Fallback (if any remaining keys) */}
          {Object.keys(details).length > 0 && (
            <Box>
              <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                RAW METADATA
              </Typography>
              <Paper variant="outlined" sx={{ p: 1.5, backgroundColor: "#1e293b", color: "#f8fafc", maxHeight: 200, overflowY: "auto" }}>
                <pre style={{ margin: 0, fontSize: "0.75rem", fontFamily: "var(--font-geist-mono)", whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                  {JSON.stringify(details, null, 2)}
                </pre>
              </Paper>
            </Box>
          )}
        </Stack>
      </Drawer>
    );
  }

  if (!activeProfileId) {
    return (
      <Box sx={{ maxWidth: 1180, mx: "auto", p: { xs: 2, md: 3 } }}>
        <Stack direction={{ xs: "column", md: "row" }} justifyContent="space-between" gap={2} sx={{ mb: 2 }}>
          <Box>
            <Typography variant="h1">Scan Profiles</Typography>
            <Typography color="text.secondary" sx={{ mt: 0.75 }}>
              Create a profile first, then import reports and review mapped findings inside that engagement.
            </Typography>
          </Box>
        </Stack>
        {profilesError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {profilesError}
          </Alert>
        )}

        <Box sx={{ display: "flex", justifyContent: "flex-start", mb: 2 }}>
          <Button
            variant="contained"
            onClick={() => {
              resetUploadForm();
              setProfileDialogOpen(true);
            }}
          >
            Upload profile
          </Button>
        </Box>

        <Card>
          <CardContent>
            <Typography variant="h3" sx={{ mb: 1.5, mt: 0.5 }}>
              Existing profiles
            </Typography>
            {profilesLoading ? (
              <Box sx={{ py: 4, display: "flex", justifyContent: "center" }}>
                <CircularProgress />
              </Box>
            ) : profiles.length === 0 ? (
              <Typography color="text.secondary" sx={{ py: 2 }}>
                No scan profiles yet.
              </Typography>
            ) : (
              <TableContainer component={Paper} variant="outlined">
                <Table size="small" sx={centeredTableSx}>
                  <TableHead>
                    <TableRow>
                      <TableCell>Name</TableCell>
                      <TableCell>Reports</TableCell>
                      <TableCell>Findings</TableCell>
                      <TableCell>Created</TableCell>
                      <TableCell>Last import</TableCell>
                      <TableCell />
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {profiles.map((profile) => (
                      <TableRow
                        key={profile.id}
                        hover
                        onClick={() => openProfile(profile.id)}
                        sx={{ cursor: "pointer" }}
                      >
                        <TableCell sx={{ fontWeight: 700 }}>{profile.name}</TableCell>
                        <TableCell>{profile.scan_count}</TableCell>
                        <TableCell>{profile.finding_count}</TableCell>
                        <TableCell>{formatDateTime(profile.created_at)}</TableCell>
                        <TableCell>{formatDateTime(profile.last_uploaded_at)}</TableCell>
                        <TableCell>
                          <Button size="small" variant="outlined" onClick={() => openProfile(profile.id)}>
                            Open
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            )}
          </CardContent>
        </Card>
        {renderProfileDialog()}
      </Box>
    );
  }

  return (
    <Box sx={{ maxWidth: 1680, mx: "auto", p: { xs: 2, md: 3 } }}>
      <Stack direction={{ xs: "column", md: "row" }} justifyContent="space-between" gap={2} sx={{ mb: 2 }}>
        <Box>
          <Button variant="text" onClick={returnToList} sx={{ mb: 1, px: 0 }}>
            Back to profiles
          </Button>
          <Typography variant="h1">{activeProfile?.name || "Engagement"}</Typography>
          <Typography color="text.secondary" sx={{ mt: 0.75 }}>
            {activeProfile?.description || "Import scan reports, deduplicate by check ID, and review mapping results."}
          </Typography>
        </Box>
        <Stack direction="row" spacing={1} sx={{ alignSelf: { xs: "stretch", md: "flex-start" } }}>
          <Button variant="outlined" color="error" onClick={deleteProfile}>
            Delete profile
          </Button>
        </Stack>
      </Stack>

      {engagementLoading && <LinearProgress sx={{ mb: 2 }} />}
      {engagementError && (
        <Alert severity={engagementError.startsWith("Deduplication completed") ? "success" : "error"} sx={{ mb: 2 }}>
          {engagementError}
        </Alert>
      )}

      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: { xs: "1fr", md: "260px 1fr" },
          gap: 2,
          mb: 2,
          minHeight: 320,
          alignItems: "stretch",
        }}
      >
        {/* Metrics Overview */}
        <Card>
          <CardContent>
            <Typography variant="h3" sx={{ mt: 1, mb: 4 }}>
              Metrics Overview
            </Typography>
            <Box
              sx={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: 2,
              }}
            >
              {[
                { label: "REPORTS", value: scans.length },
                { label: "UNIQUE CHECKS", value: uniqueChecks },
                { label: "MAPPED THREATS", value: overview.filter((row) => Number(row.total_violations) > 0).length },
                { label: "TOTAL FINDINGS", value: activeProfile?.finding_count ?? totalViolations },
              ].map((item) => (
                <Box
                  key={item.label}
                  sx={{
                    backgroundColor: "#f1f5f9",
                    borderRadius: 2,
                    p: 1.5,
                    textAlign: "center",
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                    justifyContent: "center",
                    minHeight: 90,
                  }}
                >
                  <Typography
                    variant="body2"
                    sx={{
                      fontSize: "0.6875rem",
                      fontWeight: 700,
                      textTransform: "uppercase",
                      letterSpacing: "0.5px",
                      color: "text.secondary",
                    }}
                  >
                    {item.label}
                  </Typography>
                  <Typography variant="h2" sx={{ mt: 0.5 }}>
                    {item.value}
                  </Typography>
                </Box>
              ))}
            </Box>
          </CardContent>
        </Card>

        {/* Reports */}
        <Card sx={{ display: "flex", flexDirection: "column" }}>
          <CardContent sx={{ display: "flex", flexDirection: "column", flex: 1 }}>
            <Stack direction={{ xs: "column", md: "row" }} justifyContent="space-between" gap={1.5} sx={{ mb: 1.5, mt: { xs: 0, md: 1 } }}>
              <Typography variant="h3">Reports</Typography>
              <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                <Button
                  variant="contained"
                  onClick={() => {
                    resetUploadForm();
                    setUploadOpen(true);
                  }}
                >
                  Add reports
                </Button>
                <Button
                  variant="outlined"
                  onClick={() => {
                    if (reportsSelectionMode) {
                      setReportsSelectionMode(false);
                      setSelectedScanIds([]);
                    } else {
                      setReportsSelectionMode(true);
                      setSelectedScanIds([]);
                    }
                  }}
                  disabled={!scans.length}
                >
                  {reportsSelectionMode ? "Cancel" : "Select"}
                </Button>
              </Stack>
            </Stack>

            {reportsSelectionMode && (
              <Stack direction="row" spacing={1} sx={{ mb: 1.5 }} alignItems="center">
                <Typography variant="body2" color="text.secondary">
                  {selectedScanIds.length} selected
                </Typography>
                <Button
                  variant="outlined"
                  color="error"
                  size="small"
                  onClick={deleteSelectedScans}
                  disabled={selectedScanIds.length === 0}
                >
                  Delete selected
                </Button>
              </Stack>
            )}

            <TableContainer component={Paper} variant="outlined">
              <Table size="small" sx={centeredTableSx}>
                <TableHead>
                  <TableRow>
                    {reportsSelectionMode && (
                      <TableCell padding="checkbox">
                        <Checkbox
                          checked={scans.length > 0 && selectedScanIds.length === scans.length}
                          indeterminate={selectedScanIds.length > 0 && selectedScanIds.length < scans.length}
                          onChange={(event) =>
                            setSelectedScanIds(event.target.checked ? scans.map((scan) => scan.id) : [])
                          }
                        />
                      </TableCell>
                    )}
                    <TableCell>Name</TableCell>
                    <TableCell>Tool</TableCell>
                    <TableCell>Findings</TableCell>
                    <TableCell>Unique checks</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>Imported</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {scans.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={reportsTableColumnCount}>
                        <Typography color="text.secondary" sx={{ py: 2 }}>
                          No reports imported yet.
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ) : (
                    scans
                      .slice((reportsPage - 1) * reportsPerPage, reportsPage * reportsPerPage)
                      .map((scan) => (
                        <TableRow key={scan.id} hover>
                          {reportsSelectionMode && (
                            <TableCell padding="checkbox">
                              <Checkbox
                                checked={selectedScanIds.includes(scan.id)}
                                onChange={(event) =>
                                  setSelectedScanIds((current) =>
                                    event.target.checked
                                      ? [...current, scan.id]
                                      : current.filter((id) => id !== scan.id)
                                  )
                                }
                              />
                            </TableCell>
                          )}
                          <TableCell sx={{ maxWidth: 250 }}>
                            <Typography sx={{ fontWeight: 700 }}>{scan.scan_name}</Typography>
                            {(() => {
                              const files = scan.source_files || "";
                              const shouldTruncate = files.length > 30;
                              const displayText = shouldTruncate
                                ? `${files.slice(0, 15)}...${files.slice(-10)}`
                                : files;
                              return shouldTruncate ? (
                                <Tooltip
                                  title={files}
                                  arrow
                                  placement="top"
                                  slotProps={{
                                    popper: {
                                      modifiers: [
                                        {
                                          name: "offset",
                                          options: { offset: [0, 35] },
                                        },
                                      ],
                                    },
                                  }}
                                >
                                  <Typography
                                    variant="body2"
                                    color="text.secondary"
                                    sx={{ cursor: "pointer", wordBreak: "break-word" }}
                                  >
                                    {displayText}
                                  </Typography>
                                </Tooltip>
                              ) : (
                                <Typography
                                  variant="body2"
                                  color="text.secondary"
                                  sx={{ wordBreak: "break-word" }}
                                >
                                  {files}
                                </Typography>
                              );
                            })()}
                          </TableCell>
                          <TableCell>{scan.tool}</TableCell>
                          <TableCell>{scan.finding_count}</TableCell>
                          <TableCell>{scan.unique_check_count}</TableCell>
                          <TableCell>{scan.status}</TableCell>
                          <TableCell>{formatDateTime(scan.created_at)}</TableCell>
                        </TableRow>
                      ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
            <Box sx={{ flex: 1 }} />
            {scans.length > 0 && (
              <Stack direction="row" alignItems="center" justifyContent="flex-end" spacing={1} sx={{ mt: 1 }}>
                <Button
                  size="small"
                  variant="text"
                  disabled={reportsPage <= 1}
                  onClick={() => setReportsPage((p) => p - 1)}
                  sx={{ minWidth: 0 }}
                >
                  ‹
                </Button>
                <Typography variant="body2" color="text.secondary">
                  {reportsPage} of {Math.ceil(scans.length / reportsPerPage)}
                </Typography>
                <Button
                  size="small"
                  variant="text"
                  disabled={reportsPage >= Math.ceil(scans.length / reportsPerPage)}
                  onClick={() => setReportsPage((p) => p + 1)}
                  sx={{ minWidth: 0 }}
                >
                  ›
                </Button>
              </Stack>
            )}
          </CardContent>
        </Card>
      </Box>

      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Stack direction={{ xs: "column", lg: "row" }} justifyContent="space-between" alignItems={{ lg: "center" }} gap={1.5}>
            <Typography variant="h3" sx={{ mt: { xs: 0, lg: 0.5 } }}>Mapping filters</Typography>
            <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap>
              <FormControl size="small" sx={filterControlSx} fullWidth>
                <InputLabel>Tool</InputLabel>
                <Select value={tool} label="Tool" onChange={(event: SelectChangeEvent) => handleToolChange(event.target.value)}>
                  <MenuItem value="">All tools</MenuItem>
                  <MenuItem value="prowler">prowler</MenuItem>
                  <MenuItem value="scoutsuite">scoutsuite</MenuItem>
                </Select>
              </FormControl>
              <FormControl size="small" sx={filterControlSx} fullWidth>
                <InputLabel>Severity</InputLabel>
                <Select
                  value={severity}
                  label="Severity"
                  onChange={(event: SelectChangeEvent) => setSeverity(event.target.value)}
                >
                  <MenuItem value="">All severities</MenuItem>
                  {severityOptions.map((option) => (
                    <MenuItem key={option.value} value={option.value}>{option.label}</MenuItem>
                  ))}
                </Select>
              </FormControl>
              <FormControl size="small" sx={filterControlSx} fullWidth>
                <InputLabel>Service</InputLabel>
                <Select
                  value={service}
                  label="Service"
                  onChange={(event: SelectChangeEvent) => setService(event.target.value)}
                  onClose={() => setServiceSearch("")}
                  MenuProps={{ autoFocus: false }}
                >
                  <ListSubheader sx={{ pt: 1, pb: 1.5, px: 1, lineHeight: 'normal' }}>
                    <TextField
                      size="small"
                      autoFocus
                      placeholder="Search services..."
                      fullWidth
                      value={serviceSearch}
                      onChange={(event) => setServiceSearch(event.target.value)}
                      onKeyDown={(event) => event.stopPropagation()}
                    />
                  </ListSubheader>
                  <MenuItem value="">All services</MenuItem>
                  {serviceOptions
                    .filter((svc) => svc.toLowerCase().includes(serviceSearch.toLowerCase()))
                    .map((svc) => (
                      <MenuItem key={svc} value={svc}>{svc}</MenuItem>
                    ))}
                </Select>
              </FormControl>
              <FormControl size="small" sx={filterControlSx} fullWidth>
                <InputLabel>Reports</InputLabel>
                <Select
                  multiple
                  value={filterScanIds.map(String)}
                  label="Reports"
                  renderValue={(selected) =>
                    selected.length ? `${selected.length} selected` : "All reports"
                  }
                  onChange={(event) => {
                    const value = event.target.value;
                    const ids = typeof value === "string" ? value.split(",") : value;
                    setFilterScanIds(ids.map((id) => Number(id)).filter(Boolean));
                  }}
                >
                  {scans.map((scan) => (
                    <MenuItem key={scan.id} value={String(scan.id)}>
                      <Checkbox checked={filterScanIds.includes(scan.id)} />
                      {scan.scan_name}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
              <Button variant="contained" onClick={fetchOverview}>
                Apply
              </Button>
              <Button
                variant="outlined"
                onClick={() => {
                  setTool("");
                  setService("");
                  setSeverity("");
                  setFilterScanIds([]);
                  setSelectedThreat(null);
                  setFindings([]);
                }}
              >
                Clear
              </Button>
            </Stack>
          </Stack>
        </CardContent>
      </Card>

      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography variant="h3" sx={{ mb: 1.5 }}>
            Mapping result by threat
          </Typography>
          {loadingOverview ? (
            <Box sx={{ display: "flex", justifyContent: "center", py: 4 }}>
              <CircularProgress />
            </Box>
          ) : overviewError ? (
            <Alert severity="error">{overviewError}</Alert>
          ) : (
            <TableContainer component={Paper} variant="outlined">
              <Table
                size="small"
                sx={{
                  ...centeredTableSx,
                  tableLayout: "fixed",
                  "& .MuiTableCell-root": {
                    ...centeredTableSx["& .MuiTableCell-root"],
                    px: 1,
                  },
                }}
              >
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ width: 86 }}>
                      <SortHeader
                        label="Threat"
                        active={overviewSortKey === "threat_id"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("threat_id")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: "26%" }}>
                      <SortHeader
                        label="Name"
                        active={overviewSortKey === "threat_name"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("threat_name")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 110 }}>
                      <SortHeader
                        label="Findings"
                        active={overviewSortKey === "total_violations"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("total_violations")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: "18%" }}>
                      <SortHeader
                        label="AWS CIS"
                        active={overviewSortKey === "cis_benchmarks"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("cis_benchmarks")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: "18%" }}>
                      <SortHeader
                        label="CIS Control"
                        active={overviewSortKey === "cis_controls"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("cis_controls")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: "18%" }}>
                      <SortHeader
                        label="CCMv4"
                        active={overviewSortKey === "ccm_controls"}
                        direction={overviewSortDirection}
                        onClick={() => toggleOverviewSort("ccm_controls")}
                      />
                    </TableCell>
                    <TableCell sx={{ width: 120 }} />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {sortedOverview.map((row) => (
                    <Fragment key={row.threat_id}>
                      <TableRow hover selected={selectedThreat === row.threat_id}>
                        <TableCell>{row.threat_id}</TableCell>
                        <TableCell sx={{ fontWeight: 700, wordBreak: "break-word" }}>{row.threat_name}</TableCell>
                        <TableCell>{row.total_violations}</TableCell>
                        <TableCell>
                          {renderReferenceValue(`overview:${row.threat_id}:aws-cis`, row.cis_benchmarks)}
                        </TableCell>
                        <TableCell>
                          {renderReferenceValue(`overview:${row.threat_id}:cis-control`, row.cis_controls)}
                        </TableCell>
                        <TableCell>{renderReferenceValue(`overview:${row.threat_id}:ccmv4`, row.ccm_controls)}</TableCell>
                        <TableCell>
                          <Button
                            size="small"
                            variant={selectedThreat === row.threat_id ? "contained" : "outlined"}
                            onClick={() => toggleFindingsForThreat(row.threat_id)}
                            disabled={Number(row.total_violations) === 0}
                          >
                            {selectedThreat === row.threat_id ? "Hide findings" : "View findings"}
                          </Button>
                        </TableCell>
                      </TableRow>
                      {selectedThreat === row.threat_id && (
                        <TableRow>
                          <TableCell colSpan={7} sx={{ backgroundColor: "#f8fafc", p: 2 }}>
                            {renderFindingsPanel(row.threat_name)}
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>

      {renderImportDialog()}
      {renderFindingDetailDrawer()}
    </Box>
  );
}
