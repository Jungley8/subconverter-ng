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
		"subng.subscriptions.v1",
		"isSubFormDirty",
		"dialog-shake",
		"subConfirmBox",
		"dialog-confirm-backdrop",
		"qrBox",
		"QRCode",
		"Shadowrocket 推荐",
		"需公网可访问",
		// The config input must tell users that leaving it blank falls back to
		// the server-side default (SUBNG_DEFAULT_CONFIG_URL).
		"留空用服务端默认",
		// The provider interval field is seconds and must send provider_interval;
		// `interval` means the client profile update interval in hours.
		"provider_interval=",
		// Every target the server can render must be selectable here,
		// otherwise the UI cannot produce it at all.
		`<option value="ssd">`,
		// Provider mode changes which node processing applies, so the switch
		// must say what stops working before the user enables it.
		"id=\"providerHint\"",
		"emoji、改名、fdn、去重都不生效",
		"id=\"configPreset\"",
		"/config-presets",
		"规则预设…",
		"params.push('emoji=' + ($('emoji').checked ? 'true' : 'false'))",
		"/short-config",
		"id=\"shortlinkBox\"",
		"id=\"shortKey\"",
		"id=\"shortToken\"",
		"id=\"shortCreateBtn\"",
		"id=\"shortUpdateBtn\"",
		"id=\"shortToggleBtn\"",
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
	if strings.Contains(body, "$('interval')") {
		t.Error("the provider interval field must not send interval= (that param is hours, not provider seconds)")
	}
}
