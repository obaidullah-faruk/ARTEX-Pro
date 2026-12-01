package agent

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestExecuteWAFW00FUsesSingleLowNoiseJSONProbe(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(name string) (string, error) {
		if name != "wafw00f" {
			t.Fatalf("unexpected binary lookup: %s", name)
		}
		return "/test/bin/wafw00f", nil
	}
	var gotBinary string
	var gotArgs []string
	runWAFW00FCommand = func(_ context.Context, binary string, args []string) ([]byte, error) {
		gotBinary = binary
		gotArgs = append([]string(nil), args...)
		return []byte(`info: probe started
[{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"},{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"}]`), nil
	}

	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	result, err := executeWAFW00F(ctx, "https://app.example.test/", 7)
	if err != nil {
		t.Fatal(err)
	}
	if gotBinary != "/test/bin/wafw00f" {
		t.Fatalf("binary = %q", gotBinary)
	}
	wantArgs := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", "7", "-p", "http://127.0.0.1:43111", "https://app.example.test/"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %#v, want %#v", gotArgs, wantArgs)
	}
	if !result.Available || !result.Detected || result.Source != "wafw00f" || !reflect.DeepEqual(result.Fingerprints, []string{"Cloudflare (Cloudflare, Inc.)"}) || !reflect.DeepEqual(result.TriggerURLs, []string{"https://app.example.test/probe"}) {
		t.Fatalf("result = %+v", result)
	}
}

func TestExecuteWAFW00FRequiresStructuredOutput(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		return []byte("not JSON"), errors.New("probe failed")
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	if _, err := executeWAFW00F(ctx, "https://app.example.test/", 7); err == nil {
		t.Fatal("expected malformed output to fail")
	}
}

func TestToolSetCachesSuccessfulWAFW00FProbeWithinWork(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	called := 0
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		called++
		return []byte(`[{"url":"https://app.example.test/","detected":false}]`), nil
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	tools := NewToolSet(nil, "worker")
	first, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || first.Cached {
		t.Fatalf("first probe = %+v, err=%v", first, err)
	}
	second, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || !second.Cached || called != 1 {
		t.Fatalf("second probe = %+v, called=%d, err=%v", second, called, err)
	}
}
