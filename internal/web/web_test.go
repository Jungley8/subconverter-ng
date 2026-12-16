package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler_ServesIndex(t *testing.T) {
	h := Handler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	for _, expected := range []string{
		"subconverter-ng",
		"<!DOCTYPE html>",
		"tabBtnConvert",
		"tabBtnManage",
		"subDialog",
		"backupDialog",
		"subExpireDate",
		"subResetDay",
		"subCost",
		"subCycle",
		"subWebsite",
		"subng.form.v1",
		"subng.subscriptions.v1",
		"isSubFormDirty",
		"dialog-shake",
		"subConfirmBox",
		"dialog-confirm-backdrop",
		"qrBox",
		"QRCode",
		"需公网可访问",
		"留空用服务端默认",
		"provider_interval=",
		`data-target="clash"`,
		`data-target="singbox"`,
		`data-target="surge"`,
		`data-target="shadowrocket"`,
		`data-target="quanx"`,
		`data-target="loon"`,
		`data-target="v2ray"`,
		`data-target="ssd"`,
		`id="providerHint"`,
		`id="switchToClashBtn"`,
		`id="advancedBox"`,
		`id="themeToggle"`,
		`id="configPreset"`,
		"/config-presets",
		"规则预设…",
		"/short-config",
		`id="shortlinkBox"`,
		`id="shortKey"`,
		`id="shortToken"`,
		`id="shortCreateBtn"`,
		`id="shortUpdateBtn"`,
		`id="shortToggleBtn"`,
		"sessionStorage",
		"Authorization",
		"resetShortlinkState",
		"qr-error",
		"生成短链接会将当前转换参数保存在服务端",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("expected body to contain %q", expected)
		}
	}
	for _, forbidden := range []string{
		`id="include"`,
		`id="exclude"`,
		`id="exclude_protocol"`,
		`id="emoji"`,
		`params.push('emoji=`,
		`$('interval')`,
		`id="tailscale"`,
		`'tailscale'`,
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("expected body not to contain %q", forbidden)
		}
	}
}
