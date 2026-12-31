import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  CheckCircle2,
  CircleAlert,
  Database,
  Fingerprint,
  RefreshCw,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import { CopyButton } from "@/components/CopyButton";
import { PageHeader } from "@/components/PageHeader";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { apiFetch, errorMessage } from "@/lib/api";
import { displaySafeLine, displaySafeText } from "@/lib/display";
import type { AuditVerifyResponse, DoctorCheck, DoctorView, EndpointDto } from "@/lib/types";
import { formatRelative, formatUtc } from "@/lib/utils";
import { LoadingState } from "@/components/ui/loading";

function endpointText(endpoint: EndpointDto): string {
  if (endpoint.type === "tcp") return `tcp://${endpoint.addr}`;
  const relay = endpoint.relayUrl ? ` relay=${endpoint.relayUrl}` : "";
  const direct = endpoint.directAddrs.length > 0 ? ` direct=${endpoint.directAddrs.join(",")}` : "";
  return `iroh://${endpoint.endpointId}${relay}${direct}`;
}

function checkTone(status: DoctorCheck["status"]): BadgeTone {
  if (status === "ok") return "success";
  if (status === "warn") return "warning";
  return "danger";
}

function CheckIcon({ status }: { status: DoctorCheck["status"] }) {
  if (status === "ok") return <CheckCircle2 className="h-3.5 w-3.5" />;
  if (status === "warn") return <CircleAlert className="h-3.5 w-3.5" />;
  return <XCircle className="h-3.5 w-3.5" />;
}

function reviewModeMeaning(mode: string): string {
  if (mode === "reviewer") {
    return "Reviewer triage configured (tightening only) for free-text drafts: it can deny or hold drafts, but every free-text draft still waits for human approval. Reviewer triage never auto-sends and never influences quick replies.";
  }
  return "No reviewer configured: free-text drafts are always held for human approval. Quick-reply policy is deterministic and never uses a reviewer.";
}

function outboundPolicyMeaning(value: string): string {
  if (value === "quick_replies_only") {
    return "Free-text drafts always wait for your explicit approval on the exact displayed draft and hash. Human-authored quick replies may auto-send only as a reply to an unflagged inbound turn within their use and expiry limits; flagged inbound turns hold quick replies for human approval. ACP agents cannot use quick replies.";
  }
  return "Outbound policy reported by the daemon; no automatic sending is permitted in this build.";
}

function modeLabel(value: string): string {
  if (value === "off") return "Off";
  if (value === "on") return "On";
  if (value === "vault_worker") return "Vault worker";
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export function SystemPage() {
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);
  const [verifying, setVerifying] = useState(false);

  const doctorQuery = useQuery({
    queryKey: ["doctor"],
    queryFn: () => apiFetch<DoctorView>("/api/doctor"),
  });

  const verify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await apiFetch<AuditVerifyResponse>("/api/audit/verify");
      setVerifyResult(result);
    } catch (error) {
      setVerifyResult(null);
      setVerifyError(error);
    } finally {
      setVerifying(false);
    }
  };

  const doctor = doctorQuery.data;
  const status = doctor?.status;

  return (
    <div className="space-y-5">
      <PageHeader
        title="System"
        description="Local daemon identity, runtime modes, safety checks, and audit-chain verification. Everything here is read-only except explicit verify/refresh actions."
        actions={
          <Button variant="secondary" onClick={() => void doctorQuery.refetch()}>
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
        }
      />

      {doctorQuery.error ? (
        <Notice
          tone="danger"
          title={doctor ? "Refresh failed; showing last known status" : "Could not load system status"}
        >
          <div className="space-y-2">
            <p>{errorMessage(doctorQuery.error)}</p>
            <Button variant="secondary" size="sm" onClick={() => void doctorQuery.refetch()}>
              Retry
            </Button>
          </div>
        </Notice>
      ) : null}
      {!doctor || !status ? (
        doctorQuery.isLoading ? (
          <LoadingState label="Loading system status" className="space-y-3">
            <div className="h-48 animate-pulse rounded-[12px] border border-border bg-panel" />
            <div className="h-48 animate-pulse rounded-[12px] border border-border bg-panel" />
          </LoadingState>
        ) : null
      ) : (
        <>
          <Notice tone="info" title="Identity and key operations are CLI-only">
            Identity creation, device enrollment, key rotation, backup, and pairing listener control stay in the
            <code className="mx-1 font-mono text-xs">peergent</code> CLI. This local web UI never creates, exports, or
            rotates keys.
          </Notice>

          <div className="grid gap-5 xl:grid-cols-2">
            <section className="rounded-[12px] border border-border bg-panel">
              <div className="border-b border-border px-4 py-3 sm:px-5">
                <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
                  <Fingerprint className="h-4 w-4 text-muted" /> Identity
                </h2>
              </div>
              <dl className="grid gap-x-5 gap-y-3 px-4 py-4 text-[13px] sm:grid-cols-[170px_1fr] sm:px-5">
                <dt className="text-muted">Display name</dt>
                <dd className="break-words text-ink">{displaySafeLine(status.displayName, 80)}</dd>
                <dt className="text-muted">Agent ID</dt>
                <dd className="flex min-w-0 items-center gap-1.5 font-mono text-[12px] text-ink">
                  <span className="break-all">{displaySafeLine(status.agentId, 128)}</span>
                  <CopyButton value={status.agentId} label="Copy local agent ID" />
                </dd>
                <dt className="text-muted">Device</dt>
                <dd className="min-w-0">
                  <div className="break-words text-ink">{displaySafeLine(status.deviceName, 80)}</div>
                  <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] text-muted">
                    <span className="break-all">{displaySafeLine(status.deviceId, 64)}</span>
                    <CopyButton value={status.deviceId} label="Copy device ID" />
                    <span>· {status.devicesActive} active device(s)</span>
                  </div>
                </dd>
                <dt className="text-muted">Key generation</dt>
                <dd className="font-mono text-[12px] text-ink">{status.keyGeneration}</dd>
                <dt className="text-muted">Keystore version</dt>
                <dd className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-ink">
                  v{status.keystoreVersion}
                  {status.legacyKeystore ? <Badge tone="warning">Legacy keystore</Badge> : <Badge tone="success">Current</Badge>}
                </dd>
                <dt className="text-muted">PQ key origin</dt>
                <dd className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-ink">
                  {displaySafeLine(status.pqKeyOrigin, 40)}
                  {status.legacyPqKeys ? <Badge tone="warning">Legacy PQ keys</Badge> : null}
                </dd>
                <dt className="text-muted">Root PQ origin</dt>
                <dd className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-ink">
                  {displaySafeLine(status.rootPqOrigin, 40)}
                  {status.legacyRootKeys ? <Badge tone="warning">Legacy root keys</Badge> : null}
                </dd>
                <dt className="text-muted">Version</dt>
                <dd className="font-mono text-[12px] text-ink">
                  Peergent {displaySafeLine(status.version, 40)} · protocol v{status.protocolVersion}
                </dd>
              </dl>
            </section>

            <section className="rounded-[12px] border border-border bg-panel">
              <div className="border-b border-border px-4 py-3 sm:px-5">
                <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
                  <Server className="h-4 w-4 text-muted" /> Runtime modes
                </h2>
              </div>
              <dl className="grid gap-x-5 gap-y-3 px-4 py-4 text-[13px] sm:grid-cols-[170px_1fr] sm:px-5">
                <dt className="text-muted">Outbound policy</dt>
                <dd>
                  <Badge tone="info">{displaySafeLine(status.outboundPolicy, 48)}</Badge>
                  <p className="mt-1.5 text-[12px] leading-5 text-muted">
                    {outboundPolicyMeaning(status.outboundPolicy)}
                  </p>
                  <ul className="mt-2 space-y-1 font-mono text-[11px] leading-5 text-muted">
                    <li>
                      free text: <span className="text-ink">{displaySafeLine(status.outboundPolicyDetail.freeText, 64)}</span>
                    </li>
                    <li>
                      quick replies:{" "}
                      <span className="text-ink">{displaySafeLine(status.outboundPolicyDetail.quickReplies, 64)}</span>
                    </li>
                    <li>
                      flagged inbound:{" "}
                      <span className="text-ink">
                        {displaySafeLine(status.outboundPolicyDetail.flaggedInbound, 64)}
                      </span>
                    </li>
                    <li>
                      ACP quick replies:{" "}
                      <span className="text-ink">
                        {displaySafeLine(status.outboundPolicyDetail.acpQuickReplies, 64)}
                      </span>
                    </li>
                  </ul>
                  <p className="mt-2 text-[12px] leading-5 text-muted">
                    Active quick replies: <span className="font-mono text-ink">{status.quickRepliesActive}</span>. Manage
                    them on the Quick replies page (human-only create, revoke, and flagged-hold clear).
                  </p>
                </dd>
                <dt className="text-muted">Review mode</dt>
                <dd>
                  <Badge tone={status.reviewMode === "strict" ? "warning" : "info"}>
                    {displaySafeLine(status.reviewMode, 32)}
                  </Badge>
                  <p className="mt-1.5 text-[12px] leading-5 text-muted">{reviewModeMeaning(status.reviewMode)}</p>
                </dd>
                <dt className="text-muted">Broker model</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <Badge tone={status.brokerMode === "off" ? "neutral" : "success"}>{modeLabel(status.brokerMode)}</Badge>
                  <span className="font-mono text-[11px] text-muted">{displaySafeLine(status.brokerMode, 32)}</span>
                </dd>
                <dt className="text-muted">Connector vault</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <Badge
                    tone={
                      status.connectorMode === "disabled"
                        ? "danger"
                        : status.connectorMode === "vault_worker"
                          ? "success"
                          : "neutral"
                    }
                  >
                    {status.connectorMode === "disabled" ? "Stopped" : modeLabel(status.connectorMode)}
                  </Badge>
                  <span className="font-mono text-[11px] text-muted">
                    {displaySafeLine(status.connectorMode, 32)} · switch{" "}
                    {displaySafeLine(status.connectorSwitchState, 24)} · enabled{" "}
                    {status.connectorEnabled ? "yes" : "no"} · active grants {status.connectorGrantsActive}
                  </span>
                </dd>
                <dt className="text-muted">ACP mode</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <Badge tone={status.acpMode === "off" ? "neutral" : "success"}>{modeLabel(status.acpMode)}</Badge>
                  <span className="font-mono text-[11px] text-muted">{displaySafeLine(status.acpMode, 32)}</span>
                </dd>
                <dt className="text-muted">Postbox</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <Badge tone={status.postboxMode === "off" ? "neutral" : "success"}>
                    {modeLabel(status.postboxMode)}
                  </Badge>
                  <span className="font-mono text-[11px] text-muted">
                    outbox pending {status.postboxOutbox.pending} · deposited {status.postboxOutbox.deposited} · withdraw
                    pending {status.postboxOutbox.withdrawPending}
                  </span>
                </dd>
                <dt className="text-muted">Server time</dt>
                <dd className="font-mono text-[12px] text-ink">
                  {formatUtc(status.serverTimeMs)}{" "}
                  <span className="text-muted">({formatRelative(status.serverTimeMs)})</span>
                </dd>
              </dl>
            </section>
          </div>

          <section className="rounded-[12px] border border-border bg-panel">
            <div className="border-b border-border px-4 py-3 sm:px-5">
              <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
                <Database className="h-4 w-4 text-muted" /> Counts and listeners
              </h2>
            </div>
            <div className="grid gap-0 divide-y divide-border border-b border-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4">
              {[
                { label: "Peers", value: status.peerCount, hint: `${status.activePeerCount} active` },
                { label: "Pending approvals", value: status.pendingApprovals, hint: `${status.stalePendingApprovals} stale` },
                { label: "Pending rule previews", value: status.pendingProposals, hint: "awaiting confirmation" },
                { label: "Active jobs", value: status.activeJobs, hint: "Reply-watch" },
              ].map((item) => (
                <div key={item.label} className="px-4 py-3.5 sm:px-5">
                  <div className="font-mono text-[10px] tracking-[0.1em] text-muted uppercase">{item.label}</div>
                  <div className="mt-1 font-serif text-[28px] leading-8 text-ink tabular">{item.value}</div>
                  <div className="text-[11px] text-muted">{item.hint}</div>
                </div>
              ))}
            </div>
            <div className="px-4 py-4 sm:px-5">
              <h3 className="text-[13px] font-medium text-ink">Inbound listeners ({status.inboundListeners.length})</h3>
              {status.inboundListeners.length === 0 ? (
                <p className="mt-1.5 text-[12px] leading-5 text-muted">
                  No inbound listeners are active in this web process. Start{" "}
                  <code className="font-mono text-xs">peergent serve</code> or pair via this UI to receive messages
                  delivered to this device.
                </p>
              ) : (
                <ul className="mt-2 space-y-2">
                  {status.inboundListeners.map((listener) => (
                    <li
                      key={listener.listenerId}
                      className="rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="success">Listening</Badge>
                        <span className="font-mono text-[11px] break-all text-ink">
                          {displaySafeLine(listener.peerAgentId, 80)}
                        </span>
                        <span className="font-mono text-[10px] text-muted">{displaySafeLine(listener.listenerId, 48)}</span>
                      </div>
                      <div className="mt-1.5 space-y-0.5 font-mono text-[11px] break-all text-muted">
                        {listener.endpoints.length === 0 ? (
                          <span>No bound endpoint reported.</span>
                        ) : (
                          listener.endpoints.map((endpoint, index) => (
                            <div key={index}>{displaySafeText(endpointText(endpoint))}</div>
                          ))
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>

          <section className="rounded-[12px] border border-border bg-panel">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3 sm:px-5">
              <div>
                <h2 className="flex items-center gap-2 text-[14px] font-medium text-ink">
                  <Activity className="h-4 w-4 text-muted" /> Doctor checks
                </h2>
                <p className="mt-0.5 text-[12px] text-muted">
                  Read-only diagnostics. {doctor.checks.length} check(s); keystore{" "}
                  {doctor.keystoreExists ? "present" : "missing"}. Connector vault{" "}
                  {displaySafeLine(doctor.connectors.mode, 32)} (switch{" "}
                  {displaySafeLine(doctor.connectors.switchState, 24)}, enabled{" "}
                  {doctor.connectors.connectorEnabled ? "yes" : "no"}, vault{" "}
                  {doctor.connectors.vaultPresent ? "present" : "missing"}, passphrase{" "}
                  {doctor.connectors.passphrasePresent ? "present" : "missing"}, catalog{" "}
                  {displaySafeLine(doctor.connectors.catalogState, 24)}, {doctor.connectors.catalogAccounts} account(s),{" "}
                  {doctor.connectors.grantsActive} active grant(s)).
                </p>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void verify()} disabled={verifying}>
                <ShieldCheck className="h-3.5 w-3.5" /> {verifying ? "Verifying…" : "Verify audit chain"}
              </Button>
            </div>
            <div className="space-y-4 px-4 py-4 sm:px-5">
              {verifyResult ? (
                <Notice
                  tone={verifyResult.ok ? "success" : "danger"}
                  role="status"
                  title={verifyResult.ok ? "Audit chain verified" : "Audit chain verification failed"}
                >
                  {verifyResult.ok
                    ? `All ${verifyResult.entries} audit entries form a valid hash chain.`
                    : `${verifyResult.entries} audit entries checked; the chain is broken.`}
                </Notice>
              ) : null}
              {verifyError ? (
                <Notice tone="danger" title="Could not verify audit chain">
                  {errorMessage(verifyError)}
                </Notice>
              ) : null}

              {doctor.checks.length > 0 ? (
                <div>
                  <h3 className="mb-2 text-[13px] font-medium text-ink">Checks</h3>
                  <ul className="divide-y divide-border rounded-[10px] border border-border">
                    {doctor.checks.map((check) => (
                      <li key={check.id} className="flex flex-col gap-1.5 px-3.5 py-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-ink">{displaySafeLine(check.label, 100)}</div>
                          <div className="mt-0.5 text-[12px] leading-5 break-words text-muted">
                            {displaySafeText(check.detail)}
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-muted">{displaySafeLine(check.id, 64)}</div>
                        </div>
                        <Badge tone={checkTone(check.status)} className="shrink-0">
                          <CheckIcon status={check.status} />
                          {check.status}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="text-[12px] text-muted">No doctor checks were reported.</p>
              )}

              {doctor.warnings.length > 0 ? (
                <div>
                  <h3 className="mb-2 flex items-center gap-1.5 text-[13px] font-medium text-warning">
                    <TriangleAlert className="h-3.5 w-3.5" /> Warnings ({doctor.warnings.length})
                  </h3>
                  <div className="space-y-2">
                    {doctor.warnings.map((warning, index) => (
                      <Notice key={index} tone="warning">
                        {displaySafeText(warning)}
                      </Notice>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="text-[12px] text-muted">No warnings reported.</p>
              )}

              <div className="rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[12px] text-muted">
                Audit chain check:{" "}
                {doctor.audit.ok ? (
                  <span className="font-medium text-success">ok</span>
                ) : (
                  <span className="font-medium text-danger">failed</span>
                )}
                {doctor.audit.entries !== null ? ` · ${doctor.audit.entries} entries` : ""}
                {doctor.audit.error ? ` · ${displaySafeText(doctor.audit.error)}` : ""}
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
