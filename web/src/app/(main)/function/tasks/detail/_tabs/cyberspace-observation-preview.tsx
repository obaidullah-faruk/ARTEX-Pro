"use client";

import { useEffect, useState } from "react";

import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { observationReasons, observationStatus } from "@/lib/cyberspace-observations";
import type { CyberspaceAssetObservation, CyberspaceAssetPreview, CyberspaceTaskEvidence } from "@/lib/types";

export function CyberspaceObservationPreview({
  assetId,
  initialCertificateMode = false,
  isIP,
  onClose,
  onEvidenceAdded,
  onOpenEvidence,
  taskId,
}: {
  assetId: number;
  initialCertificateMode?: boolean;
  isIP: boolean;
  onClose: () => void;
  onEvidenceAdded: (item: CyberspaceTaskEvidence) => void;
  onOpenEvidence: () => void;
  taskId: string;
}) {
  const [preview, setPreview] = useState<CyberspaceAssetPreview | null>(null);
  const [error, setError] = useState("");
  const [providerId, setProviderId] = useState("");
  const [certificateMode, setCertificateMode] = useState(initialCertificateMode);
  const [fingerprint, setFingerprint] = useState("");
  const [running, setRunning] = useState(false);
  const [lookupError, setLookupError] = useState("");
  const [observation, setObservation] = useState<CyberspaceAssetObservation | null>(null);
  const [savingEvidence, setSavingEvidence] = useState(false);
  const [savedReceipt, setSavedReceipt] = useState("");
  const certificateProvider = preview?.certificate_provider;
  const certificateProviders = certificateProvider ? [certificateProvider] : [];
  const providers = certificateMode ? certificateProviders : (preview?.providers ?? []);
  const readyProviders = providers.filter((provider) => provider.lookup_ready);
  const selectedProvider = providerId || (readyProviders.length === 1 ? readyProviders[0]?.id : "");
  const canObserve = Boolean(selectedProvider && (!certificateMode || fingerprint.trim()));
  const busy = running || savingEvidence;
  const evidenceAdded = Boolean(savedReceipt && observation?.evidence_receipt === savedReceipt);
  const assetKind = isIP ? "ip" : "domain";
  const assetDescription = isIP
    ? "查询会将下方单个公网 IP 发送给 Shodan，核验过去 30 天的索引记录。"
    : "查询会将下方完整域名发送给所选供应商，可能消耗账户额度。";
  const lookupLabel = isIP ? "核验 IP" : "核验域名";

  useEffect(() => {
    let active = true;
    api
      .taskCyberspacePreview(taskId, assetId)
      .then((result) => {
        if (active) setPreview(result);
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : "无法读取核验预览");
      });
    return () => {
      active = false;
    };
  }, [assetId, taskId]);

  function switchMode(certificate: boolean) {
    if (certificateMode === certificate) return;
    setCertificateMode(certificate);
    setProviderId("");
    setObservation(null);
    setLookupError("");
  }

  async function observe() {
    if (!selectedProvider || !canObserve) return;
    setRunning(true);
    setLookupError("");
    setObservation(null);
    try {
      setObservation(
        await api.observeTaskAsset(taskId, assetId, selectedProvider, certificateMode ? fingerprint : undefined),
      );
    } catch (reason) {
      setLookupError(reason instanceof Error ? reason.message : "资产核验失败");
    } finally {
      setRunning(false);
    }
  }

  async function addEvidence() {
    const receipt = observation?.evidence_receipt;
    if (!receipt || evidenceAdded || savingEvidence) return;
    setSavingEvidence(true);
    try {
      const item = await api.saveTaskCyberspaceEvidence(taskId, receipt);
      setSavedReceipt(receipt);
      onEvidenceAdded(item);
      toast.success("已加入任务证据");
    } catch (reason) {
      toast.error(reason instanceof Error ? reason.message : "无法加入任务证据");
    } finally {
      setSavingEvidence(false);
    }
  }

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{isIP ? "公网 IP 核验" : "域名核验"}</SheetTitle>
          <SheetDescription>
            {certificateMode ? "查询会将下方公网 IP 和证书指纹发送给 ZoomEye，可能消耗账户额度。" : assetDescription}
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-5">
          {error && (
            <p className="text-destructive text-sm" role="alert">
              {error}
            </p>
          )}
          {preview && (
            <>
              <dl className="space-y-1">
                <dt className="text-muted-foreground text-xs">{isIP ? "公网 IP" : "完整域名"}</dt>
                <dd className="break-all font-mono text-sm">{preview.ip ?? preview.domain}</dd>
              </dl>
              {isIP && (
                <fieldset className="flex gap-2">
                  <legend className="sr-only">核验内容</legend>
                  <Button
                    size="sm"
                    variant={certificateMode ? "outline" : "secondary"}
                    aria-pressed={!certificateMode}
                    disabled={busy}
                    onClick={() => switchMode(false)}
                  >
                    IP 索引
                  </Button>
                  <Button
                    size="sm"
                    variant={certificateMode ? "secondary" : "outline"}
                    aria-pressed={certificateMode}
                    disabled={busy}
                    onClick={() => switchMode(true)}
                  >
                    TLS 证书
                  </Button>
                </fieldset>
              )}
              {certificateMode && readyProviders.length > 0 && (
                <div className="space-y-2">
                  <Label htmlFor="cyberspace-certificate-sha1">证书 SHA-1 指纹</Label>
                  <Input
                    id="cyberspace-certificate-sha1"
                    className="font-mono"
                    placeholder="40 位十六进制，可用冒号分隔"
                    value={fingerprint}
                    maxLength={64}
                    disabled={busy}
                    onChange={(event) => {
                      setFingerprint(event.target.value);
                      setObservation(null);
                      setLookupError("");
                    }}
                  />
                </div>
              )}
              <div className="space-y-2">
                <h3 className="font-medium text-sm">候选供应商</h3>
                {providers.length ? (
                  <ul className="flex flex-wrap gap-2">
                    {providers.map((provider) => (
                      <li key={provider.id}>
                        <Badge variant="outline">
                          {provider.name}
                          {!provider.lookup_ready && " · 待接入"}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-muted-foreground text-sm">
                    {certificateMode
                      ? "证书核验需要任务选用 ZoomEye，并在全局配置中启用。"
                      : "请检查任务选择和全局启用状态。"}
                  </p>
                )}
              </div>
              {readyProviders.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {!certificateMode && (
                    <Select value={selectedProvider} onValueChange={setProviderId} disabled={busy}>
                      <SelectTrigger aria-label="选择核验供应商">
                        <SelectValue placeholder="选择核验供应商" />
                      </SelectTrigger>
                      <SelectContent>
                        {readyProviders.map((provider) => (
                          <SelectItem key={provider.id} value={provider.id}>
                            {provider.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                  <Button size="sm" disabled={!canObserve || busy} onClick={() => void observe()}>
                    {running && <Spinner />}
                    {certificateMode ? "核验证书" : lookupLabel}
                  </Button>
                </div>
              )}
              {lookupError && (
                <p className="text-destructive text-sm" role="alert">
                  {lookupError}
                </p>
              )}
              {observation && (
                <div className="space-y-2 rounded-lg border p-3 text-sm" aria-live="polite">
                  <div className="flex items-center gap-2">
                    <span>{observation.provider}</span>
                    <Badge variant="outline">{observationStatus[observation.status]}</Badge>
                  </div>
                  {observation.reason && (
                    <p className="text-muted-foreground">
                      {observationReasons[observation.reason] ?? "供应商核验失败"}
                    </p>
                  )}
                  {observation.count !== undefined && <p>DNS 数据集计数 {observation.count}</p>}
                  <p>查询时间 {new Date(observation.queried_at).toLocaleString()}</p>
                  {!isIP && (
                    <p>
                      观测时间 {observation.observed_at ? new Date(observation.observed_at).toLocaleString() : "未知"}
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    {observation.evidence_receipt && (
                      <Button
                        size="sm"
                        disabled={savingEvidence}
                        onClick={() => (evidenceAdded ? onOpenEvidence() : void addEvidence())}
                      >
                        {savingEvidence && <Spinner />}
                        {evidenceAdded ? "查看任务证据" : "加入证据"}
                      </Button>
                    )}
                    <CopyButton
                      label="复制摘要"
                      successMessage="已复制核验摘要"
                      text={JSON.stringify(
                        {
                          asset: preview.ip ?? preview.domain,
                          kind: certificateMode ? "certificate" : assetKind,
                          provider: observation.provider,
                          status: observationStatus[observation.status],
                          reason: observation.reason
                            ? (observationReasons[observation.reason] ?? "供应商核验失败")
                            : undefined,
                          count: observation.count,
                          queried_at: observation.queried_at,
                          observed_at: observation.observed_at ?? null,
                        },
                        null,
                        2,
                      )}
                    />
                  </div>
                </div>
              )}
            </>
          )}
          {!error && !preview && (
            <div className="flex items-center gap-2 text-muted-foreground text-sm" role="status">
              <Spinner /> 读取核验预览
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
