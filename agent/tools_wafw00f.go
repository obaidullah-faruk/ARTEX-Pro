package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	defaultWAFW00FTimeout = 7
	maxWAFW00FTimeout     = 15
)

var wafw00fLookPath = exec.LookPath

var runWAFW00FCommand = func(ctx context.Context, binary string, args []string) ([]byte, error) {
	return exec.CommandContext(ctx, binary, args...).CombinedOutput()
}

type wafw00fProbeInput struct {
	Target         string `json:"target,omitempty"`
	Profile        int    `json:"profile,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type wafw00fJSONRecord struct {
	URL          string `json:"url"`
	Detected     bool   `json:"detected"`
	Firewall     string `json:"firewall"`
	Manufacturer string `json:"manufacturer"`
	TriggerURL   string `json:"trigger_url"`
}

// WAFW00FProbeResult uses wafw00f's stable JSON fields rather than asking the
// engine to infer a WAF from free-form tool text.
type WAFW00FProbeResult struct {
	Source       string   `json:"source"`
	Available    bool     `json:"available"`
	Target       string   `json:"target"`
	Detected     bool     `json:"detected"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	TriggerURLs  []string `json:"trigger_urls,omitempty"`
	Cached       bool     `json:"cached,omitempty"`
}

func (t *ToolSet) wafw00fProbe() actool.CoreTool {
	return writeTool("detect_wafw00f",
		"使用 wafw00f 对一个已授权 Web 服务进行一次低频 WAF 指纹识别。识别到防护只会触发低噪测试策略，不代表已被封禁；不得把它用于未在任务授权范围内的目标。仅批准服务模式必须传 profile，非标准 SNI、连接地址或 Host 画像不会执行此探测，以免改变已确认的连接语义。",
		obj(map[string]any{
			"target":          str("完整资产测试模式的 HTTP(S) URL；仅允许当前任务已确认资产"),
			"profile":         intp("仅批准服务模式使用的服务画像编号，从 1 开始"),
			"timeout_seconds": intp("单次探测网络超时秒数，3-15，默认 7"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var input wafw00fProbeInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("WAF 探测参数无效：" + err.Error()), nil
			}
			target, timeout, err := t.wafw00fTarget(ctx, input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result, err := t.executeWAFW00FOnce(ctx, target, timeout)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		})
}

func (t *ToolSet) executeWAFW00FOnce(ctx context.Context, target string, timeoutSeconds int) (WAFW00FProbeResult, error) {
	t.wafProbeMu.Lock()
	defer t.wafProbeMu.Unlock()
	if result, ok := t.wafProbeResults[target]; ok {
		result.Cached = true
		return result, nil
	}
	result, err := executeWAFW00F(ctx, target, timeoutSeconds)
	if err != nil {
		return WAFW00FProbeResult{}, err
	}
	if t.wafProbeResults == nil {
		t.wafProbeResults = make(map[string]WAFW00FProbeResult)
	}
	t.wafProbeResults[target] = result
	return result, nil
}

func (t *ToolSet) wafw00fTarget(ctx context.Context, input wafw00fProbeInput) (string, int, error) {
	run := RunInfoFrom(ctx)
	if !run.NetworkRestricted || run.EgressProxy == "" || t.taskID <= 0 || t.as == nil {
		return "", 0, fmt.Errorf("wafw00f 仅能在已确认授权范围的红队专项中执行")
	}
	timeout := input.TimeoutSeconds
	if timeout == 0 {
		timeout = defaultWAFW00FTimeout
	}
	if timeout < 3 || timeout > maxWAFW00FTimeout {
		return "", 0, fmt.Errorf("wafw00f timeout_seconds 必须为 3-%d", maxWAFW00FTimeout)
	}
	if len(t.approvedServices) > 0 {
		if input.Profile < 1 || input.Profile > len(t.approvedServices) || strings.TrimSpace(input.Target) != "" {
			return "", 0, fmt.Errorf("仅批准服务模式必须指定 profile，且不能指定 target")
		}
		service := t.approvedServices[input.Profile-1]
		if service.Scheme != "http" && service.Scheme != "https" {
			return "", 0, fmt.Errorf("已批准服务不是 HTTP(S)")
		}
		if service.ConnectAddress != "" || service.HTTPHost != "" || service.TLSMode == "explicit" || service.TLSMode == "none" {
			return "", 0, fmt.Errorf("该服务使用非标准连接画像；wafw00f 无法保留其 Host/SNI/连接地址语义，请使用 request_approved_service 的响应继续判断")
		}
		return wafw00fURL(service.Scheme, service.Host, service.Port), timeout, nil
	}
	if input.Profile != 0 || strings.TrimSpace(input.Target) == "" {
		return "", 0, fmt.Errorf("完整资产测试模式必须指定已授权 HTTP(S) target")
	}
	parsed, err := url.Parse(strings.TrimSpace(input.Target))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", 0, fmt.Errorf("target 必须是无凭据的 HTTP(S) URL")
	}
	host := parsed.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("target 缺少主机名")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = normalizeServiceHost(host)
		if host == "" {
			return "", 0, fmt.Errorf("target 主机名无效")
		}
	}
	authorized, reason, err := t.as.TaskCyberspaceExecutionTargetMatch(ctx, t.taskID, host)
	if err != nil {
		return "", 0, fmt.Errorf("检查 wafw00f 目标授权失败：%w", err)
	}
	if !authorized {
		return "", 0, fmt.Errorf("target 不在已确认授权范围：%s", reason)
	}
	port := requestPort(parsed)
	return wafw00fURL(parsed.Scheme, host, port), timeout, nil
}

func wafw00fURL(scheme, host string, port int) string {
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/"}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		u.Host = host
	}
	return u.String()
}

func executeWAFW00F(parent context.Context, target string, timeoutSeconds int) (WAFW00FProbeResult, error) {
	binary, err := wafw00fLookPath("wafw00f")
	if err != nil {
		return WAFW00FProbeResult{}, fmt.Errorf("未安装 wafw00f；请按官方发行版安装后重试")
	}
	run := RunInfoFrom(parent)
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutSeconds+10)*time.Second)
	defer cancel()
	// -r avoids following a redirect into a different host. Do not use -a: the
	// default first-match behavior intentionally minimizes anomalous requests.
	args := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", strconv.Itoa(timeoutSeconds), "-p", run.EgressProxy, target}
	raw, commandErr := runWAFW00FCommand(ctx, binary, args)
	records, err := parseWAFW00FJSON(raw)
	if err != nil {
		if commandErr != nil {
			return WAFW00FProbeResult{}, fmt.Errorf("wafw00f 执行失败：%v；输出无法解析为 JSON", commandErr)
		}
		return WAFW00FProbeResult{}, fmt.Errorf("解析 wafw00f 输出失败：%w", err)
	}
	if commandErr != nil {
		return WAFW00FProbeResult{}, fmt.Errorf("wafw00f 执行失败：%v", commandErr)
	}
	result := WAFW00FProbeResult{Source: "wafw00f", Available: true, Target: target}
	fingerprints := make(map[string]struct{})
	triggerURLs := make(map[string]struct{})
	for _, record := range records {
		if !record.Detected {
			continue
		}
		result.Detected = true
		fingerprint := strings.TrimSpace(record.Firewall)
		if manufacturer := strings.TrimSpace(record.Manufacturer); manufacturer != "" && manufacturer != "None" && manufacturer != "Unknown" {
			fingerprint += " (" + manufacturer + ")"
		}
		if fingerprint != "" && fingerprint != "None" {
			fingerprints[fingerprint] = struct{}{}
		}
		if trigger := strings.TrimSpace(record.TriggerURL); trigger != "" {
			triggerURLs[trigger] = struct{}{}
		}
	}
	result.Fingerprints = sortedStrings(fingerprints)
	result.TriggerURLs = sortedStrings(triggerURLs)
	return result, nil
}

func parseWAFW00FJSON(raw []byte) ([]wafw00fJSONRecord, error) {
	start := strings.IndexByte(string(raw), '[')
	end := strings.LastIndexByte(string(raw), ']')
	if start < 0 || end < start {
		return nil, fmt.Errorf("未找到 JSON 结果")
	}
	var records []wafw00fJSONRecord
	if err := json.Unmarshal(raw[start:end+1], &records); err != nil {
		return nil, err
	}
	return records, nil
}

func sortedStrings(values map[string]struct{}) []string {
	items := make([]string, 0, len(values))
	for value := range values {
		items = append(items, value)
	}
	sort.Strings(items)
	return items
}
