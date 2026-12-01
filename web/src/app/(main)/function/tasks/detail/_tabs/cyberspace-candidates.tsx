"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { CyberspaceCandidateEvidence, CyberspaceTaskCandidate, CyberspaceTaskCandidatePage } from "@/lib/types";

const providers: Record<string, string> = {
  task_egress: "任务网络出口拦截",
  fofa: "FOFA",
  hunter_qax: "奇安信鹰图",
  hunter_how: "hunter.how",
  shodan: "Shodan",
  zoomeye: "ZoomEye",
  quake_360: "360 Quake",
  virustotal: "VirusTotal",
  chaos: "ProjectDiscovery Chaos",
  securitytrails: "SecurityTrails",
};

const ownership: Record<string, string> = {
  same_root_domain: "同根域",
  dns_a_record: "同根域直连 A/AAAA",
  dns_cname: "CNAME 解析链",
  dns_associated_ip: "DNS 关联地址",
  icp_match: "ICP备案匹配",
  certificate_subject_org_match: "证书持有者组织匹配",
  authorized_target_ip: "起始 IP 位于已确认授权范围",
  human_confirmed_ownership: "任务成员已确认归属",
};

const changeLabels = { sources: "搜索来源", ownership: "归属依据", service_hints: "被动服务线索" };
const priorities: Record<string, string> = { high: "高", medium: "中", low: "低" };
const relations: Record<string, string> = {
  subdomain: "子域名",
  icp: "ICP备案",
  certificate_subject_org: "证书组织",
  passive_service: "被动服务记录",
  shared_infrastructure: "CDN/WAF/共享入口地址",
  cdn_waf_or_shared_edge: "CDN/WAF/共享入口地址",
  direct_dns_address: "直连 A/AAAA 地址",
  cname_resolution: "CNAME 解析",
  cname_owned_address: "CNAME 终点归属已确认",
  dns_passive_service: "DNS 地址的被动服务记录",
  human_member_review: "任务成员复核",
};
const handlingStatuses: Record<string, string> = {
  pending: "待成员复核",
  auto_accepted: "已自动纳入测试",
  approved: "成员已批准",
  rejected: "已排除",
};
const testStates: Record<string, string> = {
  not_scheduled: "尚未入队",
  queued: "等待测试",
  running: "测试中",
  completed: "测试已完成",
  needs_review: "测试需复核",
};

function listLabels(values: string[], labels: Record<string, string>): string {
  return values.map((value) => (Object.hasOwn(labels, value) ? labels[value] : value)).join("、") || "未记录";
}

function displayTime(value?: string): string {
  return value ? new Date(value).toLocaleString() : "未知";
}

function EvidenceDetails({ evidence }: { evidence: CyberspaceCandidateEvidence }) {
  return (
    <dl className="space-y-1.5">
      <div>
        <dt className="inline font-medium">来源 </dt>
        <dd className="inline">{listLabels(evidence.sources, providers)}</dd>
      </div>
      <div>
        <dt className="inline font-medium">归属依据 </dt>
        <dd className="inline">{listLabels(evidence.ownership_evidence, ownership)}</dd>
      </div>
      {evidence.relation && (
        <div>
          <dt className="inline font-medium">来源关系 </dt>
          <dd className="inline">{listLabels(evidence.relation.split(","), relations)}</dd>
        </div>
      )}
      {evidence.icp && (
        <div>
          <dt className="inline font-medium">ICP备案 </dt>
          <dd className="inline">{evidence.icp}</dd>
        </div>
      )}
      <div>
        <dt className="font-medium">被动服务线索</dt>
        <dd>
          {evidence.service_hints?.length ? (
            <ul className="space-y-1">
              {evidence.service_hints.map((hint) => (
                <li key={JSON.stringify(hint)}>
                  {[
                    listLabels([hint.source], providers),
                    hint.host,
                    hint.connect_address && `连接地址 ${hint.connect_address}`,
                    hint.protocol,
                    hint.port,
                    hint.title,
                    hint.server,
                    hint.organization && `网络组织 ${hint.organization}`,
                    hint.asn && `ASN ${hint.asn}`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </li>
              ))}
            </ul>
          ) : (
            "未记录"
          )}
        </dd>
      </div>
      {!!evidence.related_addresses?.length && (
        <div>
          <dt className="inline font-medium">关联地址 / CNAME 目标 </dt>
          <dd className="inline font-mono">{evidence.related_addresses.join("、")}</dd>
          <p className="text-muted-foreground text-xs">
            仅记录 DNS、CNAME 或被动记录中的关联关系；共享入口地址不会因此自动纳入测试范围。
          </p>
        </div>
      )}
    </dl>
  );
}

function CandidateRow({
  item,
  taskId,
  onDecided,
}: {
  item: CyberspaceTaskCandidate;
  taskId: string;
  onDecided: () => void;
}) {
  const [reason, setReason] = React.useState("");
  const [selectedServiceHints, setSelectedServiceHints] = React.useState<number[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [resultReviewReason, setResultReviewReason] = React.useState(item.result_review_reason ?? "");
  const [reviewingResult, setReviewingResult] = React.useState(false);
  const review = item.last_review;
  const changed = item.changed_fields ?? [];
  const needsReview = changed.length > 0;
  const requiresServiceSelection =
    !item.evidence.ownership_evidence.includes("same_root_domain") ||
    /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:]+$/i.test(item.domain);
  async function decide(decision: "approve" | "reject") {
    const explanation = reason.trim();
    if (explanation.length < 2) {
      toast.error("请填写成员复核依据");
      return;
    }
    setSaving(true);
    try {
      await api.decideTaskCyberspaceCandidate(taskId, item.candidate_id, decision, explanation, selectedServiceHints);
      toast.success(decision === "approve" ? "候选已批准并加入测试队列" : "候选已排除");
      onDecided();
    } catch (error) {
      toast.error(`候选处理失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }
  async function reviewResult(decision: "confirmed" | "follow_up") {
    const explanation = resultReviewReason.trim();
    if (explanation.length < 2) {
      toast.error("请填写测试结果复核依据");
      return;
    }
    setReviewingResult(true);
    try {
      await api.reviewTaskCyberspaceCandidateResult(taskId, item.candidate_id, decision, explanation);
      toast.success(decision === "confirmed" ? "测试结果已复核" : "已标记需要跟进");
      onDecided();
    } catch (error) {
      toast.error(`结果复核失败：${(error as Error).message}`);
    } finally {
      setReviewingResult(false);
    }
  }
  return (
    <li className="rounded-lg border">
      <details>
        <summary className="cursor-pointer rounded-lg px-3 py-2.5 text-sm focus-visible:outline-ring">
          <span className="break-all font-medium">{item.domain}</span>{" "}
          <Badge variant={needsReview || item.handling_status === "pending" ? "secondary" : "outline"}>
            {needsReview ? "证据有变化" : (handlingStatuses[item.handling_status] ?? item.handling_status)}
          </Badge>
          <span className="block break-words pl-4 text-muted-foreground text-xs">
            {listLabels(item.evidence.sources, providers)} · {listLabels(item.evidence.ownership_evidence, ownership)}
          </span>
        </summary>
        <div className="space-y-3 break-words border-t p-3 text-sm">
          <div className="text-muted-foreground text-xs">
            <p>ARTEX 最近获取时间 {displayTime(item.collected_at)}</p>
            <p>
              授权匹配：{item.authorization_matched ? "是" : "否"} · {item.authorization_reason}
            </p>
            <p>
              处理状态：{handlingStatuses[item.handling_status] ?? item.handling_status} · 测试状态：
              {testStates[item.test_state] ?? item.test_state}
            </p>
            <p>关联发现数：{item.finding_count}</p>
            {!!item.finding_summaries?.length && (
              <ul className="list-disc space-y-1 pl-5 text-foreground">
                {item.finding_summaries.map((summary) => (
                  <li key={summary}>{summary}</li>
                ))}
              </ul>
            )}
            {(item.test_state === "completed" || item.test_state === "needs_review") && (
              <section className="mt-3 space-y-2 border-t pt-3 text-foreground">
                <h4 className="font-medium">测试结果复核</h4>
                {item.test_state === "needs_review" && (
                  <p className="text-muted-foreground text-xs">
                    测试未正常完成，只能标记需要跟进；确认结果需所有测试意图正常完成。
                  </p>
                )}
                {item.result_review_status && (
                  <p className="text-muted-foreground text-xs">
                    {item.result_review_status === "confirmed" ? "已确认结果" : "需要跟进"} · 复核时间{" "}
                    {displayTime(item.result_reviewed_at)}
                    {item.result_review_reason ? ` · ${item.result_review_reason}` : ""}
                  </p>
                )}
                <Textarea
                  value={resultReviewReason}
                  disabled={reviewingResult}
                  onChange={(event) => setResultReviewReason(event.target.value)}
                  placeholder="记录对测试结论和发现的复核意见"
                  rows={2}
                />
                <div className="flex flex-wrap gap-2">
                  {item.test_state === "completed" && (
                    <Button
                      size="sm"
                      disabled={reviewingResult || resultReviewReason.trim().length < 2}
                      onClick={() => void reviewResult("confirmed")}
                    >
                      {reviewingResult && <Spinner data-icon="inline-start" />}
                      确认结果
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={reviewingResult || resultReviewReason.trim().length < 2}
                    onClick={() => void reviewResult("follow_up")}
                  >
                    标记需跟进
                  </Button>
                </div>
              </section>
            )}
            {item.handling_reason && <p>处理说明：{item.handling_reason}</p>}
          </div>
          <EvidenceDetails evidence={item.evidence} />
          {review && (
            <section className="space-y-2 border-t pt-3">
              <h4 className="font-medium">{needsReview ? "上次结论" : "评估结论"}</h4>
              <p className="text-muted-foreground text-xs">
                {listLabels([review.priority], priorities)}优先级 · 保存时间 {displayTime(review.recorded_at)}
              </p>
              <p className="whitespace-pre-wrap">{review.assessment}</p>
              {needsReview && (
                <>
                  <p className="text-muted-foreground text-xs">
                    有变化的证据 {changed.map((field) => changeLabels[field]).join("、")}
                  </p>
                  <details>
                    <summary className="cursor-pointer font-medium">上次评估保存时的证据</summary>
                    <div className="pt-2">
                      <EvidenceDetails evidence={review.evidence} />
                    </div>
                  </details>
                </>
              )}
            </section>
          )}
          {item.handling_status === "pending" && (
            <section className="space-y-2 border-t pt-3">
              <label htmlFor={`candidate-review-${item.candidate_id}`} className="font-medium">
                成员复核依据
              </label>
              <Textarea
                id={`candidate-review-${item.candidate_id}`}
                value={reason}
                disabled={saving}
                onChange={(event) => setReason(event.target.value)}
                placeholder="说明如何确认资产归属、服务价值及授权覆盖"
                rows={3}
              />
              {!!item.evidence.service_hints?.length && (
                <fieldset className="space-y-2">
                  <legend className="font-medium text-sm">批准纳入测试的具体服务</legend>
                  {item.evidence.service_hints.map((hint, index) => (
                    <label
                      htmlFor={`candidate-service-${item.candidate_id}-${index}`}
                      key={JSON.stringify(hint)}
                      className="flex items-start gap-2 text-sm"
                    >
                      <Checkbox
                        id={`candidate-service-${item.candidate_id}-${index}`}
                        checked={selectedServiceHints.includes(index)}
                        disabled={saving}
                        onCheckedChange={(checked) =>
                          setSelectedServiceHints((current) =>
                            checked === true ? [...current, index] : current.filter((selected) => selected !== index),
                          )
                        }
                      />
                      <span>
                        {[
                          hint.host,
                          hint.connect_address && `连接地址 ${hint.connect_address}`,
                          hint.protocol,
                          hint.port && `端口 ${hint.port}`,
                          hint.title,
                          hint.server,
                          hint.organization && `网络组织 ${hint.organization}`,
                          hint.asn && `ASN ${hint.asn}`,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </span>
                    </label>
                  ))}
                </fieldset>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  disabled={
                    saving ||
                    reason.trim().length < 2 ||
                    (requiresServiceSelection && selectedServiceHints.length === 0) ||
                    (!!item.evidence.service_hints?.length && selectedServiceHints.length === 0)
                  }
                  onClick={() => void decide("approve")}
                >
                  {saving && <Spinner data-icon="inline-start" />}
                  批准并测试
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={saving || reason.trim().length < 2}
                  onClick={() => void decide("reject")}
                >
                  排除候选
                </Button>
              </div>
              {!item.authorization_matched && (
                <p className="text-muted-foreground text-xs">
                  候选主机本身未命中授权范围；只能选择主机或连接地址已命中授权范围的具体服务，服务会在提交时由后端再次校验。
                </p>
              )}
              {requiresServiceSelection && !item.evidence.service_hints?.length && (
                <p className="text-muted-foreground text-xs">
                  此候选需要具体服务线索才能批准，当前没有可核验的服务记录。
                </p>
              )}
            </section>
          )}
        </div>
      </details>
    </li>
  );
}

export function CyberspaceCandidates({ taskId, onClose }: { taskId: string; onClose: () => void }) {
  const [request, setRequest] = React.useState({ offset: 0 });
  const [page, setPage] = React.useState<CyberspaceTaskCandidatePage | null>(null);
  const [failed, setFailed] = React.useState(false);
  const { offset } = request;

  React.useEffect(() => {
    let active = true;
    api.taskCyberspaceCandidates(taskId, request.offset).then(
      (result) => {
        if (active) setPage(result);
      },
      () => {
        if (active) setFailed(true);
      },
    );
    return () => {
      active = false;
    };
  }, [taskId, request]);

  function load(nextOffset: number) {
    setPage(null);
    setFailed(false);
    setRequest({ offset: nextOffset });
  }

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex flex-col gap-0 sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>搜索候选</SheetTitle>
          <SheetDescription>查看本任务已保存的被动发现证据与评估结论。</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-medium text-sm">候选及评估状态</h3>
            <Button size="sm" variant="outline" onClick={() => load(0)}>
              刷新
            </Button>
          </div>
          {failed && (
            <p role="alert" className="text-destructive text-sm">
              无法读取搜索候选，请刷新重试。
            </p>
          )}
          {!failed && !page && (
            <div role="status" className="flex items-center gap-2 text-muted-foreground text-sm">
              <Spinner /> 正在读取搜索候选
            </div>
          )}
          {page && page.items.length === 0 && <p className="text-muted-foreground text-sm">当前任务暂无搜索候选。</p>}
          {page && page.items.length > 0 && (
            <ul className="space-y-2">
              {page.items.map((item) => (
                <CandidateRow key={item.candidate_id} item={item} taskId={taskId} onDecided={() => load(0)} />
              ))}
            </ul>
          )}
          {page && (offset > 0 || page.has_more) && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={offset === 0}
                onClick={() => load(Math.max(0, offset - page.limit))}
              >
                上一页
              </Button>
              <Button size="sm" variant="outline" disabled={!page.has_more} onClick={() => load(offset + page.limit)}>
                下一页
              </Button>
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
