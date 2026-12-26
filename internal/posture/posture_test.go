package posture_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vpn-ztna/vpn-ztna/internal/posture"
)

func TestPostureCollectorAndSCIM(t *testing.T) {
	facts := (posture.LocalCollector{}).CollectAll(context.Background())
	if facts.OS == "" || !facts.EDRRunning || !facts.Managed {
		t.Fatalf("unexpected default posture facts: %+v", facts)
	}
	t.Setenv("ZTNA_EDR_DISABLED", "1")
	facts2 := (posture.LocalCollector{}).CollectAll(context.Background())
	if facts2.EDRRunning {
		t.Fatal("expected EDRRunning=false when ZTNA_EDR_DISABLED=1")
	}

	scim := posture.NewSCIMHandler().Handler()
	req, _ := http.NewRequest(http.MethodPost, "/scim/v2/Users", bytes.NewBufferString(`{"userName":"alice@acme.com","active":true}`))
	rec := httptest.NewRecorder()
	scim.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("SCIM create user failed: %d", rec.Code)
	}
	req, _ = http.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
	rec = httptest.NewRecorder()
	scim.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("SCIM list users failed: %d", rec.Code)
	}
}
