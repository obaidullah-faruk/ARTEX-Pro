"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { CyberspaceCandidateEvidence, CyberspaceTaskCandidate, CyberspaceTaskCandidatePage } from "@/lib/types";

const providers: Record<string, string> = {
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
  icp_match: "ICP备案匹配",
  certificate_subject_org_match: "证书持有者组织匹配",
};

const changeLabels = { sources: "搜索来源", ownership: "归属依据", service_hints: "被动服务线索" };
const priorities: Record<string, string> = { high: "高", medium: "中", low: "低" };
const relations: Record<string, string> = { subdomain: "子域名", icp: "ICP备案", certificate_subject_org: "证书组织" };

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
                  {[listLabels([hint.source], providers), hint.protocol, hint.port, hint.title, hint.server]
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
    </dl>
  );
}

function CandidateRow({ item }: { item: CyberspaceTaskCandidate }) {
  const review = item.last_review;
  const changed = item.changed_fields ?? [];
  const needsReview = changed.length > 0;
  const reviewStatus = review ? "已评估" : "未评估";
  return (
    <li className="rounded-lg border">
      <details>
        <summary className="cursor-pointer rounded-lg px-3 py-2.5 text-sm focus-visible:outline-ring">
          <span className="break-all font-medium">{item.domain}</span>{" "}
          <Badge variant={needsReview ? "secondary" : "outline"}>{needsReview ? "待复核" : reviewStatus}</Badge>
          <span className="block break-words pl-4 text-muted-foreground text-xs">
            {listLabels(item.evidence.sources, providers)} · {listLabels(item.evidence.ownership_evidence, ownership)}
          </span>
        </summary>
        <div className="space-y-3 break-words border-t p-3 text-sm">
          <div className="text-muted-foreground text-xs">
            <p>ARTEX 最近获取时间 {displayTime(item.collected_at)}</p>
            <p>供应商观测时间 未知</p>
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
                <CandidateRow key={item.candidate_id} item={item} />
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
