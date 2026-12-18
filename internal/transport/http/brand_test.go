// Copyright 2026 The OpenTrusty Authors
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestIdentityPagesShowLocalBrand(t *testing.T) {
	h := &Handler{}
	for path, render := range map[string]http.HandlerFunc{"/login": h.OIDCLogin, "/consent": h.OIDCConsent} {
		t.Run(path, func(t *testing.T) {
			page := httptest.NewRecorder()
			render(page, httptest.NewRequest("GET", path, nil))
			html := page.Body.String()
			if !strings.Contains(html, "OpenTrusty IDS") || !strings.Contains(html, `action="`+path+`"`) {
				t.Fatal("expected IDS branding and the original form destination")
			}
			mark, err := os.ReadFile("ids.svg")
			if err != nil {
				t.Fatal(err)
			}
			uri := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(mark)
			for _, attr := range []string{"src", "href"} {
				if !strings.Contains(html, attr+`="`+uri+`"`) {
					t.Errorf("expected self-contained IDS logo in %s", attr)
				}
			}
		})
	}
}
